# Plan: M2 slice 4, engine reading

**Status:** draft 2, 2026-12-10, revised by an agent for the main Claude session after a review of draft 1 (written 2026-12-09) by two lenses, fitness and adversarial, and a skeptic. The review record at the end lists every finding and what changed. This is the plan the builders of slice 4 follow: it gathers in one place what the M2 design, its dated notes, the tree layout and the records of slices 1 and 3 say slice 4 must do. It writes no note into any design, review or specification. Section 5.8 and section 8 list the notes and decisions it asks the main session for.

**How to read it.** "Design 5.2" is a section of `docs/design-m2-tree-and-commit.md` read with every dated note beside it, a later note winning over an earlier one and over the text. "M2R-n" is a condition of its delta check (`docs/review-m2-design.md`), applied there as a dated note, and "M2-Dn" is one of its decisions (its section 14). "Layout 5" is a section of `docs/design-m2-tree-layout.md`, "L-n" one of its decisions and "LR-n" a condition of its review. "Slice 3 review" means the slice 3 record in `docs/review-m2-slices.md`, cited by finding id. "F-nnn" is a rule of `docs/format-spec.md`: draft 5 on this branch, draft 6 once slice 2 is merged, which amends F-200 and F-202 and renumbers nothing [repo: slice 2's branch at `a737a6a`]. "S4-n" numbers a choice this plan makes. Labels: [judgement] is an estimate or a choice made here; [recall] is a fact from memory that nobody here checked; [repo] is a fact read in the file named.

**The owner's answers.** The owner answered all six M2 questions "yes to all six" on 2026-12-09 (the note beside design 13.2). For slice 4 this means: the sentinel waits 24 hours before a seen segment that is present but not delivered makes planning report-only (question 5; design 5.6, M2-D18); the 150 MiB budget counts the memory the operating system shows for the program, with its live data also reported (question 6; LR-21); and the reader-side rules of design section 7 hold as written (question 3), so the brackets "waits for the owner's answer" in F-213 to F-226 and in `ci/rules-later.txt` are now moot.

## 1. Scope

### 1.1 What slice 4 builds

From design 12 item 4, its note M2R-15 and the memory layout's note beside it:

- **Creating a vault:** `NewVault`, `VaultDraft` and `Create` with the recovery-key read-back (design 5.1, M2-D59) and the refusal of a non-empty `keys/` (F-084, M2-D38).
- **Opening and refreshing:** `Open` (design 5.2 with its notes) and `Refresh` (design 5.3 with its notes), the gate (design 4.2, 5.1), `Snapshot`, `Close`.
- **Damaged and newer state:** a durable state file whose two copies are damaged, or that is of a newer schema, is never saved until accepting the folder rebuilds it (S4-7, section 2.5; design 6.1, "Versions").
- **Key files:** reading `keys/` first in every refresh, with the not-delivered, not-ready and misnamed rules that segments follow (F-188, F-162; design 5.4); the key ring, supersession (S4-8), current and retired keys, the current key generation, `anchors` and `keyfiles` within the budget of section 5, the Locked states without the hold, set-aside, an older vault, the stored-copy unlock, and the key-file half of minWriter (design 7.1, 7.2, 7.7; F-081, F-082, F-164, F-165, F-171, F-189, F-213, F-221 to F-225).
- **Accepting the folder:** `Unlock`, `PlanAcceptFolder`, `AcceptFolder` with the write-back of a current key's key file and the rebuild of damaged state, the durable `accepted` list, `PendingAccepted` and `AckAccepted` (design 7.7; M2R-5 to M2R-9; F-226).
- **Segments:** listing one shard at a time, change signals, not delivered with back-off and the 24-hour report, misnamed files and duplicates (design 5.4; F-018, F-019, F-021, F-162, F-188); classifying a segment (design 5.5); waiting for a key (F-187); held newer-format segments (F-036); the merge in published steps that end at segment boundaries (L-12, LR-2); facts files of other devices' segments (M2R-9).
- **The sentinel and its neighbours:** the seen set with the 88-byte row of LR-16, report-only decided before the first published step, the 24-hour grace, another vault (M2R-26), the missing-segment check as one function M8 extends (design 1.4), withholding (F-233), the presence check of packs (design 5.7, M2-D58), the orphan clock (design 5.3.1), and timers whose budget never drops the clocks that decide report-only or an older vault (S4-10, section 5.7).
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. Read "the seen set with a row of 40 bytes and an index entry of 8 in memory, its two hashes in the `seen/xx` files" for "the seen set with the 88-byte row of LR-16": the main session's decision D2 of 2026-12-10 makes cut 2 of the layout's section 8 slice 4's plan (the note beside Q4 under "Decisions by the main session", and section 2.3's `seenSet`).)*
- **The tree's history file and cache:** the `tree.Store` over a `state.Log`, opened and cut back at Open (L-6), the cache key, loading and catch-up, the write policy (L-11, LR-10), rebuilds (L-5, L-10, LR-10) and unpublishing first (LR-13).
- **Reading:** `Snapshot.Entry`, `Read`, `Content`, `MatchContent` (design 5.1, 5.7; L-8).
- **Status:** the facts of design 5.8 that slice 4 can know (section 2.2).
- **Measurement:** `BenchmarkMemoryAt200k` in `internal/engine` (L-14; the note beside design 9.5).
- **Below the engine:** `format.Cutoff.BodyHash`; three tree queries if slice 2 has not added them; and, if the main session agrees, a store listing in batches (section 2.6).

Segments under retired keys "simply wait until slice 6" (design 12 item 4). This plan reads that as: a segment under a retired key that is not yet in the seen set is not merged in slice 4, and one already merged stays merged until slice 6 judges it again (S4-2, question Q10).

### 1.2 What slice 4 leaves to later slices

- **Slice 5 (M2R-15):** `Commit`, `SplitBatch` and everything in design section 4; the Commit-refusal halves of F-082, F-165, F-222, F-223 and SC-35, with F-082's citation on `TestLockedByUnreadableNewerKeyFile`; F-189's record-level maximum (`MaxRaiseLevel`) and `TestEffectiveMinWriter`, while slice 4 tests the key-file half (`TestKeyFileMinWriterStopsWrites`, section 6.3); F-226's "nothing sealed under a key no key file holds"; `TestLostStateRejoin` (F-228, SC-16's engine half, M2R-44); `Snapshot.SealedByThisDevice` and the seen row's "own" flag (S4-3); resolving pending own lines at Open (the note beside design 4.9 step 3) and the 16-abandoned-lines budget (the slice 3 note beside design 4.9); the stops "provider full" and "create-only writes unsupported", which only a failed write sets; the `AcceptResult` case driven by a real commit (section 6, `TestAcceptResultNamesOwnVersions`).
- **Slice 6 (M2R-15):** the acceptance filter and everything it decides (F-185, F-214 to F-220, F-234, F-235); counting runs and walks; refused facts and their budget; reversal; the merge hold with all its triggers and endings, so the hold halves of F-224, F-225 and F-226 (`TestHoldEnds`); `TestRefreshKeysFirst` (F-212), although slice 4 already reads `keys/` first; R7-18's waiting and its Status fact (M2R-30); M2R-21's reason for a hold whose triggers are still arriving; `ReadRefused`, `Acknowledge`, `Snapshot.Refused`, `Snapshot.RefusedOwn`.
- **Slice 7:** the simulator. **Slice 8:** the benchmarks other than `BenchmarkMemoryAt200k`.
- **M3 and M4:** what design 1.4 lists, unchanged.

### 1.3 Rules

Slice 4 completes these rules, and the change that adds each test removes the rule's line from `ci/rules-later.txt` (CONTRIBUTING.md):

| Rule | What slice 4 builds | Test that cites it (section 6) |
|---|---|---|
| F-081 | entries only from authenticated, not superseded key files | `TestAnchorsOnlyFromAuthenticated` |
| F-084 | `Create` refuses a `keys/` with a considered file | `TestCreateRefusesNonEmptyKeys` |
| F-162 | refusals of misnamed files, segments and key files, remembered by object id only | `TestMisnamedRefusalByObjectID` |
| F-164 | `ErrOtherBuild` when no key file was authenticated before | `TestOpenRefusesOtherBuildVault` |
| F-171 | the recorded vault id; other vaults' key files ignored | `TestOpenChoosesVaultWhenJoining` (sub-step 4), `TestForeignVaultKeyFilesIgnored` |
| F-187 | a pack or segment under an unknown key waits | `TestWaitingForKey` |
| F-188 | not delivered, segments and key files: retried, reported after 24 hours | `TestNotDeliveredReportedAfter24h` |
| F-213 | supersession, current keys, stored copies, older keys refused | `TestOpenRefusesOlderKey` |
| F-221 | the current key generation is the smallest | `TestLockedByHigherKeyGeneration` |
| F-233 | withholding is warn-only (S4-4, question Q6) | `TestWithholdingWarnOnly` |

Slice 4 builds part of these rules; their lines stay, as M2R-15 and the comments in `ci/rules-later.txt` say, and slice 4's tests do not cite them, since `TestRuleCoverage` fails when a listed rule is cited [repo: `internal/archtest/rules_test.go`, `ruleCheckCoverage`]:

| Rule | Slice 4's part | The slice that removes the line |
|---|---|---|
| F-082 | the Locked state and its Status fact (`TestLockedByUnreadableNewerKeyFile`) | 5 (Commit writes nothing) |
| F-165 | Locked by another build | 5 |
| F-189 | the key-file half, as a Status fact and a write stop (`TestKeyFileMinWriterStopsWrites`) | 5 (record half and Commit) |
| F-212 | `keys/` before segments in each refresh | 6 (`TestRefreshKeysFirst`, with the hold) |
| F-222 | seen set, sentinel, report-only, the 24-hour grace | 5 |
| F-223 | an older vault, the 24-hour rule for key files | 5 |
| F-224 | Locked by a higher key generation, without the hold | 6 |
| F-225 | set-aside of files present | 6 (the lapse of absent entries) |
| F-226 | write-back, rebuild of damaged state, `accepted` | 6 (vanished hold triggers) |

Slice 2 as committed keeps four lines of its own [repo: `ci/rules-later.txt` on slice 2's branch at `a737a6a`, unchanged at `bc7b29d`]: F-200, F-202 and F-203 until a test shows `doctor` listing a record (M4), and F-207 until the engine's orphan clock releases a root once 1 hour and a full listing have passed (design 5.3.1, which slice 4 builds) and a test shows `doctor` listing a record placed by its own node or by a file. So slice 4's tests cite none of the four: `TestOrphanReleasedAfterHourAndFullListing` cites F-210 and F-023 (weak, question Q7), and `TestReadMovedFileWhosePutIsNotAHead` and `TestContentFromHistoryFile` cite F-126, the content home. Sub-step 8 rewrites F-207's reason to say the clock half is built and only `doctor`'s test remains. Slice 2 removed the lines of F-199, F-201, F-204 to F-206 and F-208 to F-211, so slice 4's tests may cite those.

F-198's engine half has no line: the store's tests in slice 1 cite F-198, and `TestOpenRefusesLayout` adds an engine test that cites it. Slice 4's tests also cite rules that M1 or slice 2 already test, where they check them (section 6). `ruleMilestone` stays 1 until M2's exit (design 12, "Exit").

### 1.4 Scenarios

- **SC-04** becomes built: `internal/engine TestBelowFloorKeyFileNotRecorded` closes "That the device does not record such a file comes with M2's device state (F-081)" [repo: `docs/scenarios.md`, SC-04's Break it by cell]. The change adds the test to the Tests cell and its break to the Break it by cell.
- **SC-35** becomes partial: `internal/engine TestPlantedKeyFileSetAside` shows Locked, reads going on, no number recorded, the set-aside, no Locked after it, and the set-aside file leaving the list once it authenticates (design 7.7, "SC-35"). "Stop writing" is slice 5's and the hold slice 6's (M2R-15), which marks it built. Slice 4 leaves SC-35's expected result as it is: design 7.6's last bullet extends it to the hold and its end "in the change that adds SC-35's test", and that text describes what slice 6 builds, so slice 6 extends it, with a dated note, when it marks the row built.
- **SC-17 and SC-28** become partial if the main session agrees (question Q8): engine tests of the sentinel's two cases, the simulator tests staying slice 7's (design 11.2). The M2R-19 note says the change that marks SC-17 adds the sentinel test at 23 and 24 hours, which is slice 4's code.

### 1.5 This plan's own choices

- **S4-1** the budget for `anchors` and `keyfiles` (section 5.4; question Q1);
- **S4-2** segments under a retired key: those not yet merged wait, those merged stay merged until slice 6 (sections 1.1 and 4.9; Q10);
- **S4-3** `Snapshot.SealedByThisDevice` and the seen row's own flag wait for slice 5 (Q14);
- **S4-4** F-233's line is removed in slice 4 (Q6);
- **S4-5** while a rebuild runs, the published snapshot reports rebuilding and report-only, `Entry` waits, and `Read` of an `Entry` taken earlier goes on (section 3.4; Q13);
- **S4-6** the seen row keeps a 32-bit hash of the file's modification time in LR-16's padding (section 2.3; Q5);
- **S4-7** a durable state file whose load gave `ErrDamaged` or `ErrNewer` is never saved until accepting the folder rebuilds it, and while any is, no durable or facts file is saved and nothing new is merged (section 2.5; Q17);
- **S4-8** supersession is computed in rounds from the keys the device already trusts, and an edge into a trusted key from a key that key's own files reach never counts (section 4.3; Q18);
- **S4-9** a key replacement is recorded whatever Rule C's budgets say, and Rule C counts only the ids that current keys' files list, with a reserve of ids for replacements (section 5.4; Q1);
- **S4-10** `timers` keeps the clocks that decide report-only or an older vault apart from the budget that unknown names share (section 5.7);
- **S4-11** the engine's per-file tables of `keys/` and of segments that cannot merge are capped, and files past the caps are counted and read again at each full listing (sections 2.3, 5.7);
- **S4-12** an acceptance drops the set-aside entries, not flagged "absent when set aside", whose file has left the folder (section 4.5; Q20).

### 1.6 Preconditions

- Slice 2 merged with slice 3. The two branches part at `43615f1`: this branch (`m2-tree-commit`, slices 1 and 3) has no `internal/tree`, and slice 2's branch (`m2-slice2-tree`) has no slice 3 [repo: `git log`]. Slice 4 starts from a branch that holds both, with the specification at draft 6 and slice 2's list of `ci/rules-later.txt`: F-200, F-202, F-203 and F-207 still listed, the other tree rules out (section 1.3).
- The tree API this plan reads is the one in the slice 2 worktree on 2026-12-09, when `merge.go` and `overlay.go` were still uncommitted. They are committed now (`9e1bb73`), and while draft 2 was written two more commits landed there (`b245122` and `bc7b29d`, property tests, fuzzing and benchmarks), which also change `merge.go` and `derive.go` and leave `ci/rules-later.txt` as it was at `a737a6a` [repo: `git log` and `git diff` there, 2026-12-10]. Draft 2 did not read the tree API again; a change there changes section 2.
- The main session's answers to section 8's questions, above all Q1 (the budget), Q3 (the memory limit) and Q4 (cut 2), which the memory layout's note beside design 12 asks for before slice 4's code.

## 2. Package layout of `internal/engine`

### 2.1 Files

Every Go file starts with the licence header of CONTRIBUTING.md.

| File | Holds |
|---|---|
| `doc.go` | the package comment, rewritten for the vault session (design 2.1) |
| `chunker.go` | M1's chunker, unchanged |
| `vault.go` | `Options`, `Limits`, `Clock`, the errors, `Vault` with the gate, `Snapshot()`, `KeyForKeychain`, `Close` |
| `create.go` | `NewVault`, `VaultDraft`, `Create`, `Wipe` |
| `open.go` | `Open`, the unlocker, the choice of vault, the stored-copy unlock |
| `keys.go` | reading `keys/` with its retries, the key ring, authentication, supersession (S4-8), current and retired keys, marks, the current key generation, Locked, an older vault, the key-file half of minWriter |
| `budget.go` | section 5's rules over `anchors` and `keyfiles` |
| `unlock.go` | `Unlock` |
| `accept.go` | `PlanAcceptFolder`, `AcceptFolder`, the damaged-state rebuild, `PendingAccepted`, `AckAccepted` |
| `refresh.go` | `Refresh`, merging and publishing in steps |
| `listing.go` | shard listing, change signals, not delivered with back-off, misnamed files, duplicates |
| `classify.go` | design 5.5 |
| `seen.go` | the in-memory seen set, the sentinel, withholding |
| `presence.go` | design 5.7's presence check |
| `timers.go` | first-seen clocks and the orphan clock |
| `treestore.go` | `treeStore`, the `tree.Store` over a `state.Log` |
| `cache.go` | the cache key, loading, catch-up, the write policy, rebuilds, unpublishing |
| `entries.go` | copying a `format.Record` into a `tree.Entry` and a `state.RecordFact` |
| `read.go` | `Entry`, `Read`, `Content`, `MatchContent`, the pack-header and inline-table caches |
| `snapshot.go` | the engine's `Snapshot` |
| `status.go` | `Status` and its facts |
| `stops.go` | `WriteStop` and `StopReason`, declared now for `Status` (design 4.1) |
| `*_test.go` | the tests of section 6, and `fixture_test.go` with the helpers: a temporary vault folder through `store.Folder`; key files from `format.EncodeKeyFile` with `seal.TestOnlyFloor(64, 1)` (F-150) and `seal.TestOnlySource`, and with a `minWriter` above 1 from `format.TestOnlyEncodeKeyFileWithMinWriter` (design 4.10, M2-D37) [repo]; segments from `format.EncodeSegment` and packs from `format.NewPackBuilder`; files planted by name for junk, truncated and misnamed cases; a fake `Clock`; a recording `store.Store` that counts calls and injects errors; a wrapper of the engine's `stateDir` (section 2.5) that fails the n-th state write or a chosen call; and a test-only variable for the string the engine puts in `CacheKey.Unicode`, so a test can force a rebuild by a changed Unicode-tables key [judgement for both seams] |

`internal/engine` is already in `ci/must-run.txt`, and slice 4 adds no fuzz target, since the engine hands every vault byte to `format` (design 2.2) [repo]. `internal/archtest/edges.txt` gains, each in the sub-step that first uses it (`TestArchAllowedEdges` fails on a listed edge nobody uses [repo]): `internal/engine -> internal/store`, `-> internal/tree`, `-> internal/wire`, `-> internal/seal`, `-> internal/state`, and `-> internal/names` if question Q11 is answered that way.

### 2.2 Exported API

Design 5.1, with the notes that change it: `Entry`, `SealedByThisDevice` and `Content` take the node and return an error (L-2, L-8, LR-13); `PendingAccepted` and `AckAccepted` (M2R-9); the Status facts of the notes beside 5.8 (M2R-21, M2R-28, M2R-30) and of condition M2R-55; the accept plan's nodes of condition M2R-48. `RefusedOwn` and `RefusedVersion.Version` (M2R-34) and `BaseKnown` (slice 3 review, fitness/refused-put-bases-unknown-unrepresentable) are slice 6's, with `RefusedVersion` itself.

```go
package engine

type Options struct {
	StateRoot string       // required: the folder that holds this device's state (6.1, M2-D49)
	Floor     seal.Floor   // seal.ProductionFloor() outside tests (D2)
	Source    *seal.Source // seal.SystemSource() outside tests
	Clock     Clock        // the engine's only source of time (design 9)
	Label     string       // this device's label (F-107); used by Commit, slice 5
	Chunking  ChunkParams  // DefaultChunkParams(); used by Commit, slice 5
	Limits    Limits
	// unexported: the budgets of section 5, which tests may lower
}

// Limits holds the engine's times (5.1); DefaultLimits gives the design's.
type Limits struct {
	Floor       time.Duration // 5 s, the batching floor; slice 5
	FullListing time.Duration // 10 min (5.4)
	Grace       time.Duration // 24 h (F-188, F-222, F-223, F-233, 5.7)
	OrphanHold  time.Duration // 1 h (5.3.1)
}

func DefaultLimits() Limits

type Clock interface {
	Now() time.Time
	After(d time.Duration) <-chan time.Time
}

var (
	ErrStaleKey   // 5.1: opens only a superseded key, or a raw key that opens nothing
	ErrNotEmpty   // 5.1, F-084
	ErrReadBack   // 5.1, M2-D59
	ErrLayout     // 5.1, F-198
	ErrOtherBuild // 5.1, F-164, with F-164's message
	// New in slice 4 [judgement for each name]:
	ErrFreshUnlock  // AcceptFolder was given a keychain key (7.7)
	ErrPlanChanged  // AcceptFolder: the folder no longer shows the plan (7.7)
	ErrOtherVault   // PlanAcceptFolder and AcceptFolder: the folder holds another vault (M2R-26)
	ErrWriteBack    // AcceptFolder: every "-restored-<k>" name is taken (M2R-6; question Q19)
	ErrSetAsideFull // AcceptFolder: the set-aside budget of section 5.4 would be passed
	ErrClosed       // a call after Close
)

type Unlocker struct { // 5.1: exactly one of Password, RecoveryKey and VaultKey
	Password    []byte
	RecoveryKey *format.RecoveryKey
	VaultKey    *seal.Key
	KeyID       [16]byte
	VaultID     [16]byte
}

func NewVault(o Options) (*VaultDraft, error)
func (d *VaultDraft) RecoveryKeyText() string
func (d *VaultDraft) ConfirmGroup(group int, typed string) bool
func (d *VaultDraft) Create(ctx context.Context, s store.Store, password []byte, argon seal.ArgonParams) (*Vault, error)
func (d *VaultDraft) Wipe()

func Open(ctx context.Context, s store.Store, u Unlocker, o Options) (*Vault, error)

func (v *Vault) Refresh(ctx context.Context) (changed bool, err error)
func (v *Vault) Snapshot() *Snapshot
func (v *Vault) Read(ctx context.Context, e Entry) (io.ReaderAt, int64, error)
func (v *Vault) Content(ctx context.Context, n format.NodeID, ver format.VersionID) (keyID [16]byte, chunks []format.ChunkRef, err error)
func (v *Vault) MatchContent(ctx context.Context, keyID [16]byte, chunks []format.ChunkRef, r io.Reader) (bool, error)
func (v *Vault) Unlock(ctx context.Context, u Unlocker) error
func (v *Vault) PlanAcceptFolder(ctx context.Context) (AcceptPlan, error)
func (v *Vault) AcceptFolder(ctx context.Context, u Unlocker, p AcceptPlan) (AcceptResult, error)
func (v *Vault) PendingAccepted() (AcceptResult, error)                                // M2R-9
func (v *Vault) AckAccepted(versions []format.VersionID, unknown []wire.ObjectID) error // M2R-9 [judgement: the shape]
func (v *Vault) Status() Status
func (v *Vault) KeyForKeychain() KeychainItem
func (v *Vault) Close() error

type Snapshot struct {
	*tree.Snapshot
	// unexported: report-only, rebuilding, the key ring copy Read uses
}

func (s *Snapshot) ReportOnly() bool // true also while Rebuilding (S4-5)
func (s *Snapshot) Rebuilding() bool // LR-13 [judgement: the name]
func (s *Snapshot) Entry(n format.NodeID, v format.VersionID) (Entry, bool, error)

type Entry struct { // 5.1; Chunks is nil only while the content waits (L-8)
	Version       format.VersionID
	Size          uint64
	KeyID         [16]byte
	ContentHome   wire.ObjectID
	Chunks        []format.ChunkRef
	ContentRecord tree.Home
}

type KeychainItem struct{ VaultID, KeyID [16]byte; Key seal.Key } // F-085's winner during a fork

type AcceptPlan struct {
	Digest     [32]byte        // of what the folder showed; AcceptFolder computes it again
	Marks      MarksView       // recorded marks and the folder's (7.7)
	Missing    []SegmentRef    // seen segments missing or changed: tag, sequence number, object id
	Unreadable []KeyFileIssue  // key files that cannot be authenticated, each with its reason
	WriteBack  []WriteBackItem // newest key file of each current key that left the folder (M2R-6: possibly under another name)
	Damaged    []DamagedFile   // durable state files damaged, accepted included: what accepting rebuilds and what is lost
	Nodes      []format.NodeID // nodes with a version the acceptance drops; any may show an older version again as a conflict copy (M2R-48) [judgement: a superset]
	// slice 6: hold triggers no longer in the folder
}

type AcceptResult struct { // own versions first (M2-D47)
	Versions []AcceptedVersion // Version, Node, Kind, Own
	Unknown  []AcceptedSegment // segments whose versions are unknown (M2R-9's residual, section 5.7)
}

type WriteStop struct{ Reason StopReason; Detail string } // 4.1; Detail never names a file
type StopReason uint8                                      // 4.1's list, plus StopKeyFilesOverBudget (section 5, question Q2)

type Status struct { // 5.8: counts, reason codes, ids and times, never a file name
	Locked                []LockedFact       // new key (F-082, F-224 without the hold), weaker settings (F-191), other build (F-165)
	ReportOnly            ReportOnlyFact     // missing or changed seen segments (tag, sequence number); another vault (M2R-26)
	OlderVault            *OlderVaultFact    // the recorded marks, what the folder shows, whether a write-back is offered
	NeedsNewer            NeedsNewerFact     // key-file half of minWriter (F-189), held newer-format segments (F-036), state newer (6.1)
	NewerFiles            int                // files refused by F-028 or F-030, warn-only (M2-D51)
	Stops                 []WriteStop        // every reason Commit would refuse now (4.2)
	Waiting               WaitingFacts       // not delivered (key files included), waiting for a key, waiting under a retired key (S4-2), withheld, data missing: each a count, the oldest first-seen time and how many are past 24 hours
	SetAside              []SetAsideFact     // object id and date
	Conflicts             int
	LosingFolders         int                // M2R-28, warn-only; acknowledging it is slice 6's Acknowledge
	SupersededKeyFiles    int                // section 5, Rule A, warn-only
	KeyFilesOverBudget    int                // section 5, Rule C
	Overflow              OverflowFacts      // counts past section 5.7's budgets: timers without a time, keys/ and segClass rows, seen/tags
	KeyFileCopiesMissing  int                // anchors entries whose keyfiles copy is missing and whose file is gone (section 3.5)
	LastStateWriteFailure *StateWriteFailure // time and class of the last failed state write (M2R-55)
	Rebuilding            bool               // LR-13
	StaleStoreFiles       int                // layout 4: a generation RemoveLogs could not remove
	Merged                bool               // for lastGoodSync (5.8)
	// slice 6: Hold, Refused, waiting runs, R7-18's unreadable key files (M2R-30)
}
```

`Snapshot`, `Read`, `Content`, `MatchContent`, `Status` and `KeyForKeychain` never take the gate; every other method of `Vault` does (design 4.2, 5.1).

*(Note beside the original, 2026-12-11, by the main Claude session, after the slice 2 fixes' review: nothing bounds how many history queries run at once outside the gate, and each one derives its node's chain into a working set of its own. On the autosaved file of 125,000 versions one `Descends` adds about 8.5 MiB of live heap and one `History` about 12 MiB, and 8 at once added up to 73 and 102 MiB on macOS and 66 and 93 MiB on Windows (the notes of this date beside the layout's section 4 and its history benchmarks), against the 12 to 15 MiB of margin the layout leaves under 150 MiB (LR-21). So slice 4 bounds the chain derivations that run at once: a counted bound that every history query takes, the tree's own (`Version`, `History`, `Descends`, and `Present` of a version that is not a head) and the engine's (`Entry`, `Content`). M3 calls the tree's snapshot directly, so the bound sits where every caller meets it: in the tree, taken inside its chain derivation and set by the engine, or in a wrapper the engine publishes in place of the snapshot [judgement]. Its size is a limit, so the owner sets it when slice 4's code starts; the budget leaves room for one derivation at a time [judgement]. Whether a query that finds the bound taken waits or returns an error goes with it. Section 6.11's benchmark adds the case: that many history queries at once on the largest chain, beside a session's merges.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding plan-bound-list-omits-heads (MAJOR) of the review of `cd01346`, on the note of 2026-12-11 above, whose words stand. Read "the tree's own (`Version`, `History`, `Descends`, `Present` of a version that is not a head in memory, and `Heads` and `HeadSetDigest` of a node that is not live)" for "the tree's own (`Version`, `History`, `Descends`, and `Present` of a version that is not a head)". `Heads` of a deleted or kept node derives the node's whole chain, `HeadSetDigest` of a node that is not live calls `Heads`, and `Present` derives for any version that is not a head in memory, so for every version of a deleted node [repo: `internal/tree/query.go` and `history.go`, at `d9f5327` and at the commit that adds this note, where `deriveChain`'s only callers are `Heads`, `Present`, `Version`, `Descends` and `History`]. The layout's note of 2026-12-10 beside cut 3 of its section 8 names the same six as reading a deleted node's chain; the investigation the note drew on named four. A bound taken inside the chain derivation covers them all; a wrapper must list them.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding plan-room-for-one-derivation-unsupported (MINOR) of the review of `cd01346`, for the owner, on the same note of 2026-12-11. "The budget leaves room for one derivation at a time [judgement]" rests on LR-21's 12 to 15 MiB, an estimate made before any measurement of Go's own memory outside the live heap, which `BenchmarkTreeMemoryAt200k` then measured at 10.81 to 11.96 MiB on Windows and 18.79 to 22.89 MiB on macOS at `d9f5327` (the notes beside design 9.5). Beside a session's merges at 1.2 million versions, where the note puts its benchmark case, the slice 2 limit, 98 MiB less that margin, left 3.70 MiB above the session's peak floor on Windows (82.34 against 86.04 MiB), and on macOS the floors of 91.32 and 91.76 MiB were already 15.14 and 16.65 MiB over the limits of 76.18 and 75.11; at the steady point after the session, 10.54 MiB was left on Windows, room for one `Descends` but not one `History`. Against 98 MiB flat, the session's peak left 15.66 MiB on Windows and 6.68 and 6.24 on macOS. So beside a session's merges not one derivation of the largest chain, about 8.5 MiB (`Descends`) or 12 (`History`), fits under the slice 2 limit on either system, nor one `Descends` under 98 MiB flat on macOS [arithmetic, counting a rise of the live heap as process memory]. The owner sets the bound's size with this in view.)*

*(Note beside the original, 2026-12-12, by the main Claude session, after the light check of this round: in the note above, the source of "18.79 to 22.89 MiB on macOS" is the two macOS runs at `d9f5327` [measured]; the notes beside design 9.5 give only their 1.2 million case, 21.82 and 22.89 MiB.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding plan-bound-release-history-iteration (MINOR) of the review of `cd01346`, on the same note of 2026-12-11. A bound taken inside the chain derivation must be held from the start of the derivation until the query drops the derived set, not only while the derivation runs: `History` derives the chain and then hands back the versions one at a time while it holds the derived set [repo: `internal/tree/history.go`], so its bound is held until the caller has read every version or stopped, and a caller that reads slowly holds it that long. The 12 MiB the note gives for one `History` is measured across that whole read [repo: `workingSet` in `internal/tree/bench_history_test.go`].)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding plan-counted-bound-unmarked-choice (NOTE) of the review of `cd01346`, for the owner, on the same note of 2026-12-11. The investigation the note drew on offered "a counted or row-weighted semaphore"; the note's "a counted bound" chose the first without saying so. Sized to the room the note judges, a count is 1, so every history query would wait for any other, a node of two versions behind the file of 125,000; a bound by rows would let short chains run together [judgement]. So whether the bound counts queries or the rows of their chains goes to the owner with its size. The note's case "beside a session's merges" is its own, not the investigation's, which also asked for the case in "the peak table" [the investigation's report].)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding layout-concurrency-mac-from-other-run (NOTE) of the review of `cd01346`, on the same note of 2026-12-11. Its "73 and 102 MiB on macOS" come from one run at `2f5ad08` (the note beside the layout's section 4); the macOS run at `d9f5327`, with which the Windows run was compared, gave 68.43 to 74.61 MiB (`Descends`) and 99.22 to 102.8 MiB (`History`) for 8 readers, through one handle or a handle each [measured once].)*

### 2.3 Unexported types

- **`vault`'s session state:** the `store.Store`, the `stateDir` (section 2.5), the gate (`sync.Mutex`) and the context `Close` cancels, the published `*Snapshot` (an `atomic.Pointer`), `anchors` as loaded and kept (section 2.5), the durable files that loaded damaged or newer (S4-7), the key ring, the key-file pass's results, the seen set, the timers, the classification of delivered segments, the cache state and the history files, and an atomic flag that a failed history read sets (section 3.3).
- **`keyRing`:** for each key id, the proven key, if any, and at most 8 unproven candidate keys from `history` blocks of recorded, not superseded key files of current keys, ranked as section 4.2 says (section 5.4 E); a proven key always wins over a candidate (design 7.2, M2-D42). Keys stay in memory only (design 6.4) and are wiped at `Close` (design 5.3, best effort). The ring is copied on change, so `Read` and `MatchContent` use an immutable copy (design 5.1).
- **`keyPass`:** the result of one pass over `keys/`: for each considered file, up to the cap of section 5.7 (S4-11), its name, size, modification time, class (authenticated, superseded, unreadable with its unverified header, other build, newer reader, malformed, not delivered or not ready with its first-seen time and next try), and for an authenticated file only the facts decisions read: its object id, `fileGen`, key id, key generation, `minWriter`, history key ids and `cutoff` readings, as its `anchors` entry holds them; for a file of a superseded key (Rule A) only its object id. Each `format.OpenedKeyFile` is dropped once its entry and its keys for the ring are taken, so a pass holds one opened file at a time [judgement]. Also the marks; the current keys and the current key generation; the Locked reasons; the older-vault state; the key-file half of minWriter; the counts past the cap.
- **`seenSet`:** one 88-byte row per seen segment (LR-16), in pages of 1,024 rows that hold no Go pointer (layout 2.2), with a hash index of 8 bytes per row, so 96 bytes per segment (layout 2.3 item 10):

  | Field | Bytes | Holds |
  |---|---|---|
  | SHA-256 | 32 | its first 16 bytes are the object id (F-012), so the id is not stored apart |
  | previous hash | 32 | F-104 |
  | sequence number | 8 | F-103 |
  | size | 4 | a segment is at most 16 MiB + 42 bytes (F-117) |
  | tag number | 4 | into the tag table |
  | key number | 2 | into the key-id table |
  | flags | 2 | own (slice 5), read under its correct name, gone (M2R-8), present in this listing, not delivered |
  | modification-time check | 4 | a 32-bit hash of the file's full 64-bit modification time, in LR-16's padding, so two different times match with probability about 2^-32 whatever the file system's time resolution (S4-6, question Q5) [judgement] |

  Names read under another name go to a small table of exceptions (LR-16). The tag and key-id tables store each distinct value once; past 2^16 key ids, a wider number is kept beside the row in a small overflow table, so a full table never fails the merge (LR-12's rule, applied to the engine's own tables [judgement]). The SHA-256 and previous hash are reached through one accessor, so cut 2 of layout 8 can move them to the `seen/xx` files without touching their users (question Q4).
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. The main session's decision D2 of 2026-12-10 (the note beside Q4 under "Decisions by the main session") makes cut 2 slice 4's plan, not a fallback: the SHA-256's last 16 bytes and the 32-byte previous hash stay in the `seen/xx` files, read through the one accessor above for walks and the fork rule, and the row in memory keeps the SHA-256's first 16 bytes, the object id, and the other fields of the table, 40 bytes, so 48 bytes per segment with the index, not 96 [judgement until slice 4 builds and measures it]. Slice 2's memory benchmark counts the seen set so since commit `7ad5d84`.)*
- **`segClass`:** for each delivered segment that is not merged, up to the cap of section 5.7 (S4-11), its class (waiting for a key, waiting under a retired key, held as newer-format, not authentic, refused per file as F-028 or F-030) and, where known, its tag, sequence number, previous hash and key id. A correctly named one is remembered with its name, size and modification time, and read again only when those change or the keys held change; a misnamed one by object id only (F-162). Few in a real vault, but a writer of the folder with no key decides how many, hence the cap; read again at Open (design 7.3).
- **`timerSet`:** the in-memory form of `state.Timers`, its entries marked protected (the clocks that decide report-only or an older vault) or not (section 5.7, S4-10), with each not-delivered file's next try (back-off) kept in memory only [judgement].
- **`cacheState`:** the merged-in-full segment ids, the segments seen but not yet merged, counters for the write policy (segments merged and spills since the last write, the time of the last write, a flag forced by LR-10), the current generation, and every older generation opened in this session, which stays open until `Close` (section 2.4).

### 2.4 The `treeStore` over `state.Log`

The one `tree.Store` in production (layout 3.3), over the history file `tree.store-<generation>` (design 6.2's note; `state.Log` names a log `<name>-<generation in hex>` [repo]):

- `Read(r)` returns `log.Read(r.Off, r.Len)`, checked by its CRC-32C (`state.ErrLogDamaged`), and safe for concurrent use [repo: `Log.Read`].
- `Append(blocks)` calls `log.Append(blocks)` and returns `tree.Ref{Off: offs[i], Len: uint32(len(blocks[i]))}`: `Log.Append` returns each frame's start, which is what `tree.Ref.Off` means [repo]. The tree hands at most 4 MiB a call (layout LR-4), under `Log.Append`'s 64 MiB, and only the engine spills, under its gate, so appends never overlap (layout 4).
- `Scan(fn)` passes `log.Scan`'s blocks through. `Log.Scan` reuses its buffer, so a block is valid only until `fn` returns [repo: `Log.Scan`; slice 3 review, fitness/log-scan-reuses-block-buffer, refuted]. The tree keeps nothing of a scanned block today [repo: `rebuildBloom` and `findAffected` in the slice 2 worktree]; question Q12 asks slice 2 to state that contract on `tree.Store.Scan`.
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: an open item of slice 2's review, open/store-scan-append-contract. `tree.Store` said that `Read` may run beside other calls and that `Append` calls never overlap, but not whether `Scan` may run beside an `Append`, which happens when a merge that removes segments runs beside the gate's spill. `Store.Scan`'s comment now says it may, as `Log.Scan` behaves: it gives every block appended before it began, since `Log.Scan` reads up to the length the log records when it begins and `Log.Append` moves that length only once its write is done [repo: `internal/state/log.go`; `TestLogConcurrentReadsWhileAppending` scans while one goroutine appends]; of an `Append` that runs as it begins, all of its blocks or none. The tree needs no more: a snapshot's own blocks were all appended before any call on it began, and another snapshot's block only adds ids to a rebuilt Bloom filter or derives a node again for nothing. So `treeStore`, which passes `log.Scan` through, keeps the contract [judgement]; the tests' store keeps it too (`TestMemStoreScanSeesBlocksBeforeIt`).)*
- **Late binding.** `tree.Decode` takes the `Store` but reads no block (layout 3.3), and the generation and length are in the key it returns. So the engine decodes over an unbound `treeStore`, opens the log named by `key.StoreGen` cut back to `key.StoreLen`, and binds it before any snapshot is published; a read before binding fails, which the tree wraps as `ErrStore` (the layout review's NOTE correctness/decode-store-binding).
- **An old generation stays open.** A rebuild during a session starts a new generation, and the snapshots taken before it keep reading their own `treeStore` over the old one until `Close`, which closes every generation opened in the session; only the next Open removes them, with `RemoveLogs` (layout 4, "Generations"; L-6). Closing the old log at the rebuild would make a held snapshot's history reads fail with `ErrStore`, which by L-5 asks for yet another rebuild.
- **After `Close`,** `Log.Close` makes reads fail (`state.ErrClosed` [repo]), which the tree wraps as `ErrStore`: a snapshot held past `Close` answers its in-memory queries and fails its history reads (layout 4).
- **A failed read** (`Read` returning an error other than after `Close`) sets the vault's atomic flag, so a failed history read from any query, the tree's own (`Version`, `History`, `Descends`) and the engine's (`Entry`, `Content`), asks the next refresh for a rebuild (section 3.3).
- A new generation is 16 bytes from `Options.Source` (layout 2.1).

### 2.5 How the engine uses `internal/state`

Every call, where it is made, and why:

| Call | Where | Why |
|---|---|---|
| `state.OpenReadOnly(root, id)` | `Open` steps 3 and 11, with `Unlocker.VaultID` set | F-164 and step 11 ask whether state records an authenticated key file, without creating a state folder [judgement] |
| `state.Open(root, id)` | `Open` step 4; `Create` | design 6.1; it removes stale temporary files [repo] |
| `Dir.LoadManifest()` | `Open` step 4 | `ErrDamaged` or `ErrNewer` stops the vault even when every other load succeeds (M2R-25) [repo] |
| `Dir.LoadAnchors`, `SaveAnchors` | load at `Open` and `AcceptFolder`, then kept in memory; save after a key-file pass, `Unlock` or `AcceptFolder` that changed it, never while S4-7 holds | design 6.2, 6.3, 7.1 |
| `Dir.LoadKeyFiles`, `SaveKeyFiles` | `Open` (step 5's stored copies, step 6's repair), when a copy is added or trimmed, `AcceptFolder`; held only while used, then dropped (section 5.5) | design 6.2; the stored-copy unlock (F-213); the write-back (7.7 step 2) |
| `Dir.LoadSeenShard(b)`, `SaveSeenShard(b, s)` | `Open` (all 256); each refresh (the shards it changed); `AcceptFolder` | design 5.6, 6.2; "gone" entries (M2R-8) |
| `Dir.LoadSeenTags`, `SaveSeenTags` | `Open`, refresh, `AcceptFolder`; saved after the seen shards it goes with (section 3.5) | the highest merged sequence number and the highest one seen lists name (F-233); order of last merge kept (slice 3 review, fitness/seen-tags-has-no-recency) |
| `Dir.LoadOwnChain`, `LoadOwnTag(tag, n)`, `state.OwnShardOf` | `Open` step 4 (`own/chain` and the shard of the latest line); `PlanAcceptFolder` and `AcceptFolder` (every own file the manifest names; own versions, question Q9) | design 7.7, M2R-9; state reports damage only when a file is loaded (M2R-25), so a damaged `own` must be loaded to stop the vault |
| `Dir.SaveOwnChain` | `AcceptFolder` with `own` damaged | a fresh tag (7.7's table) |
| `Dir.LoadRefused` | `Open` | the refused-version map and the cache key; empty until slice 6 writes it |
| `Dir.LoadTimers`, `SaveTimers` | `Open`, each refresh | design 6.2 `timers` |
| `Dir.LoadAccepted`, `SaveAccepted` | `AcceptFolder`, `PendingAccepted`, `AckAccepted` | M2R-9 |
| `Dir.SaveFacts(id, f)` | each refresh, before a segment enters the seen set | one copy for another device's segment (M2R-9) |
| `Dir.LoadFacts(id)` | `AcceptFolder` | the versions of dropped segments (M2R-9) |
| `Dir.FactsIDs`, `RemoveFacts` | `Open` | removes a facts file that is not own and that no seen entry, gone ones included, names (M2R-12, slice 3 review fitness/no-api-to-list-or-remove-facts) [judgement: own ones wait for slice 5's fresh-tag rule] |
| `Dir.LoadCache(read)` | `Open` | `read` calls `tree.Decode` and must not call the Dir [repo]; `ErrNewer` sets `StopStateNewer`, and the session then runs without the cache and never calls `SaveCache` |
| `Dir.SaveCache(write)` | the write policy of section 3.4 | `write` calls `Snapshot.Encode`, which writes the same bytes on its two passes [repo] |
| `Dir.CreateLog`, `OpenLog`, `RemoveLogs` | rebuild; `Open` with a cache, retried on Windows (section 3.4); `Open` | L-6, layout 4 and 7; `OpenLog`'s `ErrNewer` sets `StopStateNewer` and the engine rebuilds into a new generation, leaving the newer file [repo: `OpenLog` does not cut a newer file] |
| `Log.Append`, `Read`, `Scan` | `treeStore` | section 2.4 |
| `Log.Sync`, `Log.Len` | before each `SaveCache`; for `CacheKey.StoreLen` | layout 7 |
| `Log.Close`, `Dir.Close` | `Vault.Close` | |
| `Dir.RebuildManifest` | `AcceptFolder`, after rebuilding damaged durable files | 7.7 [repo: its doc names this use] |

The engine makes these calls through a small unexported interface, `stateDir`, which `*state.Dir` satisfies, so tests can fail the n-th write or a chosen call (`TestRefreshCrashOrder`, `TestStoreCutBackAtOpen`) [judgement]; `*state.Log` is reached only through `treeStore`, which tests can wrap the same way.

A state error other than `ErrNewer` or `ErrDamaged` (an unreadable copy, a disk error) stops the refresh or `Open` before it acts, and `Status` records its time and class (design 6.3, "A failed state write"; slice 3 review, durability/unreadable-copy-reported-damaged; M2R-55). `ErrOverCap` should not happen, since section 5's budgets keep every file below its cap, `seen/tags` and the engine's own tables included (section 5.7); one that does is such a failed write.

**Damaged and newer files (S4-7, question Q17).** A durable file whose load gave `ErrDamaged` (both copies damaged, or missing while the manifest names it, M2R-25) or `ErrNewer` is never saved until `AcceptFolder` rebuilds it, so it is never reset in silence (design 6.1, "Versions"; M2-D19). Nothing in `internal/state` prevents it: `writeTwo` refuses only a copy of a newer schema, and `saveDurable` writes while the manifest is damaged [repo: `internal/state/dir.go`], so `SaveAnchors` would write over two damaged copies, and the next load would succeed with the stop gone and F-226's M2R-5 refusal no longer applying, since it applies only while `anchors` must be rebuilt. So, while any durable file is damaged or newer:

- `Open` and `Refresh` still list, read, classify and report, and the key-file pass runs in memory, so the key ring, Locked and an older vault stay right; but no durable file is saved (`anchors`, `keyfiles`, the seen shards, `seen/tags`, `own`, `refused`, `accepted`), no facts file is written, and nothing new is merged, so nothing is published that state would need to remember (design 5.3 step 9) [judgement: the simplest safe choice];
- `Unlock` authenticates and refreshes in memory and saves nothing;
- Open's tree is the cache when it loads and its key's other inputs match, with no catch-up and no rebuild for segments the seen set as loaded lacks, and otherwise a rebuild from the seen set as loaded;
- the rebuildable files (`timers`, `tree.cache`, the history file) are still written, unless one is itself newer.

`ErrDamaged` sets `StopStateDamaged`, which only `AcceptFolder` ends, by rebuilding the damaged files (section 4.8); `PlanAcceptFolder` lists them. `ErrNewer` from any state file, the cache and the history file included, sets `StopStateNewer` and skips that file's writes, which state refuses anyway [repo: `writeTwo`, `SaveCache`], so the engine treats that refusal as expected, not as a failed write; only a newer build ends it. One damaged copy beside a good one is repaired by state on load, with no stop [repo].

### 2.6 Additions below the engine

- **`internal/format`:** `func (c Cutoff) BodyHash() (sum [32]byte, ok bool)`, the SHA-256 of a block's stored body, `ok` false for a block a caller built. `anchors` records each block's body hash (design 6.2; `state.Cutoff.BodyHash`), and the format keeps the body unexported [repo: `Cutoff.body`, `KeyFile.addCutoffBody`], while only `format` may parse vault bytes (CONTRIBUTING.md). Test: `TestCutoffBodyHash` in `internal/format`, citing F-169.
- **`internal/tree`,** asked of slice 2 before it closes (question Q12), or added by slice 4 with tree tests citing the tree's rules:
  - `Objects(fn func(ObjectUse) bool)`: each pack and each location-0x03 segment that a kept head names, once, with its key id and, for a pack, the end of the last frame its entries name. Design 5.7's presence check needs it, and `Chunk` only looks one chunk up.
  - `Using(obj wire.ObjectID) []VersionRef`: the heads, by node and version, whose chunk lists name an object, for the versions Status lists for missing data and M3's heal (design 5.7, 1.4).
  - `LosingFolders() []format.NodeID`, or a count: M2R-28's warn-only fact. `NodeView.Losing` gives it per node, and no query lists such nodes [repo].
  - A sentence on `Store.Scan`: the block is valid only until `fn` returns (section 2.4).

  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: built in slice 2 by commit `7a08534`, as decision Q12 asks, so slice 4 adds none of them. In `internal/tree`: `Snapshot.Objects(fn func(ObjectUse) bool)`, `Snapshot.Using(obj wire.ObjectID) []VersionRef` and `Snapshot.LosingFolders() []format.NodeID`, a list rather than a count, in `objects.go`, with the types `ObjectUse` and `VersionRef` in `api.go`; and `Store.Scan`'s comment in `store.go` says that a block is valid only until `fn` returns.)*
- **`internal/store`, if the main session agrees (question Q21):** an optional interface that hands a listing over in batches, for example `ListEach(ctx, kind, shard, fn func([]Item) error)`, which `store.Folder` implements by reading the folder 1,024 entries at a time [judgement: the name and the size], so a `keys/` that someone planted with very many files is never held as one listing. Without it, the engine lists `keys/` with one `List(KindKey, "")`, and that listing's transient is counted in the peak (section 5.7, R8). Test: in `internal/store`, citing F-017.

  *(Note beside the original, 2026-12-11, by an agent for the main Claude session: both additions of this section that were still to build are built, in sub-step 1. `format.Cutoff.BodyHash` is in `internal/format/keyfile.go`, tested by `TestCutoffBodyHash`. In `internal/store`, the optional interface is `BatchLister`, with `ListEach(ctx, kind, shard, fn func([]Item) error) error`, which `Folder` implements in `folder.go` by reading each folder 1,024 entries at a time (`listBatch`). Its doc says what a caller may rely on: the files `List` would return, chosen by the same code; batches of 1 to 1,024 items, in no order; each batch's slice valid only until `fn` returns; `fn`'s error and `ctx`'s returned as they are; and, after any error, only part of the listing handed over, so a file missing from it may still be there. Tests: `TestListEachMatchesList` (F-017) and, on Unix, `TestListEachUnixEntries` (F-017, F-195, F-236). A dated note beside the M2 design's 2.1 records both.)*

## 3. Open and Refresh

### 3.1 Open, step by step

Design 5.2 with its notes, in this order:

1. **Layout (F-198).** Ask `store.LayoutChecker.CheckLayout` when the store has it (the slice 1 note beside step 1). An error wrapping `store.ErrLayout`, which names the entry standing in a folder's place, gives `ErrLayout` naming it. That is the case only when no real folder of the exact name exists and a case variant, a link, or an entry of the exact name that is not a folder stands there; a case variant beside the exact folder is ignored (M2R-31 and its slice 1 note).
2. **Read `keys/`.** `List(KindKey, "")`. A `keys/` that is missing, empty, or holds only files not delivered does not end Open here: step 5's stored copies may still open the vault, and step 11 says when Open waits. Read each file with `wire.ReadCapped` at most its cap plus one byte (F-007, F-086). A name that `format.ParseKeyFilePath` accepts must hash to its name, or the file is not delivered (F-015, F-018), and it gets a first-seen time once state is open (step 4). A read error other than "not found" is "not ready", treated like a file not delivered (design 5.4, "Read errors"). Any other name is read by content (F-019). Parse with `format.ParseKeyFile(b, o.Floor)` (F-074 steps 1 to 3) and keep each file's class (section 2.3). A file not delivered cannot be unlocked, but still counts for the older-vault check (design 7.1).
3. **Another build (F-164).** When at least one key file is considered and every one is of another format minor (`format.ErrKeyFileOtherBuild`, F-027; or a `minReader` above the level, F-030, whose minor also differs [judgement]), and state records no key file of the expected vault that this device authenticated, return `ErrOtherBuild`. With `Unlocker.VaultID` set, state is read with `state.OpenReadOnly`; joining, there is no expected vault, so the answer is `ErrOtherBuild`. A device that authenticated one before goes on, and step 6 Locks it as another build (F-165; M2-D66).
4. **Choose the vault (F-171).** With `VaultID`, keep that vault's files by their unverified header vault id. Joining, group the files by header vault id and try the unlocker on each group, the group with the highest `fileGen` first, within F-077's caps in total [judgement, design 5.2 step 3]; a recovery key picks by fingerprint first (F-146); joining with no key file of any vault ends at step 11. Then `state.Open(root, vaultID)`, and `LoadManifest`, `LoadAnchors`, `LoadKeyFiles`, the 256 seen shards, `LoadSeenTags`, `LoadOwnChain` and the own shard that holds the latest line (`state.OwnShardOf`), `LoadRefused`, `LoadTimers`, `LoadAccepted`. `own` is loaded so that a damaged one stops the vault now, not at the next acceptance; older own shards are loaded by `PlanAcceptFolder` and `AcceptFolder` [judgement]. `ErrDamaged` sets `StopStateDamaged` and `ErrNewer` sets `StopStateNewer`; both open read-only and report-only, and section 2.5's rule S4-7 then holds: such a file is never saved until accepting the folder rebuilds it (design 6.1, "Versions"; M2-D19). A new vault id starts empty and is recorded with the first entry (F-171).
5. **Authenticate (design 5.2 step 4).** A raw key: `KeyFile.UnlockWithVaultKey` on the files of its key id (F-079). A password: `format.UnlockWithPassword` (F-077, F-078). A recovery key: `format.UnlockWithRecoveryKey` (F-146). Then, against state:
   - When nothing present opens, which includes a `keys/` that is missing, empty or holds only files not delivered, try the unlocker on the `keyfiles` copies of current keys' files that are not in the folder as files this build can read (F-213). One that opens opens the vault read-only as "an older vault is being served" (F-213, F-223), at once when no file is listed at that copy's name. When that copy's file is listed but not delivered, the vault is instead waiting, writes going on, for 24 hours from first sight, and older only after that or once the file leaves the listing (M2R-33, whose note beside design 5.2 step 4 wins over step 9's text). So junk at the only key file's name, or an emptied `keys/`, still opens the vault on a device whose state records it, and `PlanAcceptFolder` and the write-back stay reachable.
   - A raw key that opens nothing present or stored, and any unlocker that opens only files of a key state records as superseded, gives `ErrStaleKey` (F-213; M2-D68).
   - A password or recovery key that opens nothing present or stored gives an error of class `wire.Waiting` when a correctly named key file is listed but not delivered, first seen less than 24 hours ago, with a name's `fileGen` above that of every delivered key file of the vault (joining: of any vault): it may be the file the new password opens, so a correct password is not called wrong (M2R-21's reason, applied to Open) [judgement]. Otherwise `format.ErrUnlock` (F-078).
   - A password unlock tells the engine the key, not the file: `UnlockWithPassword` returns an `OpenedKeyFile` with no exported link to its `KeyFile` [repo]. The engine then authenticates each file of that key id with `UnlockWithVaultKey`, which also makes the key proven (design 7.2) [judgement: no `format` change needed]. In every case, a file "opens" when it authenticates under any key the unlocker yields: its proven key and the history keys of the files it opens.
6. **The key-file pass** (section 4) over every considered file, as a refresh does: anchors, current and retired keys, Locked, an older vault, minWriter. The `keyfiles` copies, then `anchors`, are saved before any key is used to judge a segment (design 6.3, "Unlocking a newer key file"; section 3.5), unless S4-7 holds, when the pass runs in memory only. Then the two repairs of section 3.5: an `anchors` entry whose `keyfiles` copy is missing, and a seen row above its tag's number in `seen/tags`.
7. **Cache or rebuild** (section 3.4): load the cache if its key matches the inputs of step 6, open the history file cut back, and merge the seen segments the cache does not hold; otherwise rebuild. `RemoveLogs` removes the other generations; one it cannot remove is counted in `StaleStoreFiles` (layout 4).
8. **Clean up facts files** (section 2.5) [judgement].
9. **A full listing and a refresh** (section 3.2, steps 2 to 9), which ends with the sentinel and the presence check; under S4-7 it merges nothing new. Open publishes once, at the end.
10. **Return** the vault, with every write stop of design 4.2 that holds in `Status.Stops`.
11. **Waiting.** No key file of the vault (joining: of any vault) is present and delivered, and state records no authenticated key file of it, so there is no stored copy to try: a device joining, or one whose state folder was lost. Open returns an error of class `wire.Waiting`, never a format error (design 5.2 step 9, J3). A device whose state records the vault never ends here: step 5 decides between an older vault, waiting with writes going on, `ErrStaleKey` and `format.ErrUnlock`.

### 3.2 Refresh, step by step

Design 5.3 with its notes. Refresh takes the gate, writes local state and never the vault folder.

0. **Layout.** `CheckLayout` first (the slice 1 note beside 5.3). A folder stood in for is not listed in this refresh, its emptiness concludes nothing, the `StopLayout` stop is set naming it, and the sentinel and the presence check skip what it holds, so planning does not turn report-only for the wrong reason [judgement on the details]. When it is `keys/` that is stood in for, the refresh keeps the last key-file pass's results and the key files' timers, and merges no segment not yet in the seen set, since F-212 puts `keys/` before any segment. A listing during which any of the three folders is stood in for is not a full listing: it does not update `timers.LastFullListing`, which the orphan clock reads (design 5.3.1) [judgement].
1. **`keys/` first (F-212, as slice 4 needs it).** List `keys/` in full. Read again each file that is new or whose size or modification time changed (design 5.4); each key file not delivered or not ready whose back-off has run out, retried as step 3 retries segments (F-188; design 5.4 and 6.2's `timers`, "key files included"), so a key file whose first read failed at an unchanged size and time, such as an online-only placeholder filled in later [recall], is still read; and, at each full listing, every refused misnamed key file whatever its size and time, a refusal being remembered by object id only (F-162, M2-D45). Run the key-file pass. Save the `keyfiles` copies, then `anchors`, before step 2 (design 6.3; section 3.5), unless S4-7 holds. The hold, which F-212 also records here, is slice 6's, and so is F-212's test.
2. **List segments and packs, one shard at a time (LR-18).** The shard names are the keys of `store.ShardTimer.ShardTimes`, taken at each listing, so every folder F-017 makes a shard folder, such as one named `AB` or a sync client's renamed copy, is listed, and its files are read by content (F-019) [repo: `ShardTimes` returns every shard folder a reader considers, by name]. At Open and every `FullListing` (10 minutes), every shard of `log/` and `packs/`; otherwise only the shards whose time changed (design 5.4). Each shard is listed with `List(kind, shard)`, processed and dropped before the next, so about 470 items are alive at once, not a listing of every file (LR-18). A store without `ShardTimer` cannot name its shards, so it gets one `List(kind, "")` of each kind at each refresh, as design 5.4 gives it a full listing each refresh, and that transient is counted in the peak (LR-18's other option). For each `log/` shard: mark present the seen rows of that shard whose correct name is listed at the recorded size; check the exceptions table's names in that shard; collect new or changed names (a new name, or a size or modification time that differs, the latter through the row's 32-bit check, S4-6). For each `packs/` shard: the presence check of section 3.2 step 8 for the objects whose first byte is the shard's. The time of a full listing goes to `timers.LastFullListing`.
3. **Identify candidates (design 5.4).** Read each with `wire.ReadCapped`; `format.IdentifySegment` checks a name against the bytes, or reads a misnamed file by content (F-018, F-019). A correctly named file that does not hash is not delivered: first-seen time in `timers.NotDelivered` (within section 5.7's budget, which never drops a seen segment's clock), retried at each refresh while its size or time keeps changing, otherwise after 1, 2, 4 and so on minutes up to the full listing; reported after 24 hours; cleared when it hashes or its name disappears (F-188, M2-D44). A misnamed identification is remembered by (name, size, modification time) in `timers.Misnamed`; a refusal only by object id, and every refused misnamed file is read again at each full listing (F-162, M2-D45). Files with one object id are one object, read once (F-021). A read error other than "not found" is "not ready", treated like a file not delivered (design 5.4, "Read errors"). A first-seen time in the future, after the clock went back, is reset to now (design 6.4).

   **The sentinel's verdict is decided here,** right after this step, from the listing, the identifications and the seen set: a seen segment missing, one present but not delivered for 24 hours, or another vault (step 8's first two bullets). Every snapshot this refresh publishes, at step 7, at a spill or at step 9, carries that verdict, so no published step says `ReportOnly()` false once this refresh knows a seen segment is missing (F-222: "report-only at once"; design 5.3 puts the sentinel before publishing) [judgement]. The presence check, withholding and the orphan clock stay after the merge, at step 8.
4. **Classify each delivered segment (design 5.5)**, from `format.ParseSegment`'s header:
   1. another format minor, or a `minReader` above the level: refused per file, counted in `NewerFiles`, warn-only, writes go on (F-028, F-030, M2-D51);
   2. a key id the device does not hold: waiting for its key (F-187), first-seen time in `timers.WaitingForKey`, reported after 24 hours;
   3. otherwise `format.OpenSegmentChain`. Not authentic: not merged, tried again whenever the keys held change (M2-D52). Held (an unknown must-understand item): not merged, its body fields kept (F-234's use is slice 6's; withholding uses them now, F-233);
   4. under a current key: admitted (no hold in slice 4);
   5. under a retired key and not in the seen set: waiting until slice 6 (S4-2), first-seen time in `timers.WaitingForKey` under the retired key's id, so it survives a restart [repo: `state.WaitingSegment` has a `KeyID`].
5. **Judge again (F-219):** slice 6. Slice 4 never removes a merged segment from the tree except by accepting the folder.
6. **Admitted segments:** a held one sets `StopNewerFormat` (F-036); withholding (step 8); the fork rule is slice 5's.
7. **Save, then merge in published steps** (section 3.3).
8. **Sentinel and presence.** The first two bullets were decided after step 3 and only reported here; the rest run now, after the merge.
   - **The seen set (F-222, design 5.6).** A seen row is present when its correct name or recorded other name is listed at the recorded size, or a file was identified with its object id (F-019, F-021). Missing: report-only at once. Present but not delivered: report-only only after 24 hours (the owner's question 5), with its first-seen time in `timers.NotDelivered`, a protected clock (section 5.7). Report-only ends by itself when every seen segment is back. Gone rows (M2R-8) never count. Segments under a retired key that stayed merged (S4-2) are checked like any other. The missing-segment check is one function, which M8 extends to accept deliberate removals (design 1.4).
   - **Another vault (M2R-26).** When no key file present carries the recorded vault id and at least one carries another, by unverified header, Status says so and planning is report-only.
   - **Withholding (F-233).** For each tag, `seen/tags` keeps the highest sequence number that merged segments' seen lists name. If no delivered segment of that tag reaches it, the tag is withheld: first-seen time in `timers.Withheld`, reported after 24 hours, never report-only. Delivered means merged, waiting under a retired key, or held under F-036, as `segClass` knows their fields; a segment waiting for its key keeps its tag sealed, so it cannot count [judgement]. The refused and hold-held cases of F-233 (M2R-45, the slice 1 note) are slice 6's.
   - **Presence of packs and 0x03 segments (design 5.7, M2-D58).** For each object a kept head names (`tree.Snapshot.Objects`, section 2.6): present and at least as long as its last frame's end, else a first-seen time in `timers.DataMissing`; after 24 hours Status lists the versions whose content it holds (`Using`). An object that comes back clears its time. Run at every full listing and whenever a `packs/` shard's time changes. A pack or segment that `Read` finds missing, as for a version that is not a kept head, read through `Content` or a history `Entry`, is handed to the next refresh, which sets its first-seen time in `timers.DataMissing` too (design 5.7, "Missing data over time").
   - **The orphan clock (design 5.3.1).** `Orphans()` gives the roots; the engine keeps each first-seen time in `timers.OrphanRoots`. A root is released once at least `OrphanHold` (1 hour) has passed since first sight and a full listing ran after that time; the release set is a whole set in each `tree.Input` (design 3.2).
     *(Note beside the original, 2026-12-11, by an agent for the main Claude session, after the review of M2's slice 2 (finding rules/f207-release-keyed-by-node): the release set names roots, not nodes. `tree.Input.Release` and `Builder.Finish` take a `map[tree.Root]bool`, where a `Root` is an orphan root's node and the parent id that holds it back, `Orphan.Root()`, the two ids a `timers.OrphanRoots` row records (`Node`, `Parent`). So each first-seen time is kept per such pair, and the set holds the pairs that are due. Before this note the set was keyed by node, so one due root released every root of its node, a conflict copy's included (condition M2R-2), and building it from per-root times released a root first seen minutes before; now a node's winner and a copy held back by different parent ids are released apart, and the roots of one node that one parent id holds back are one pair with one time (the note of this date beside the M2 design's 3.2).)*
9. **Persist and publish.** Timers, then the cache if the write policy says so (section 3.4). A failed history read flagged since the last refresh asks for a rebuild here (section 3.3). Return `changed`.

### 3.3 Merging and publishing in steps

- **Copy each record** of an admitted segment into a `tree.Entry` (design 3.1; `format.Record`'s `Raw` and `Fields` alias the body [repo]), with `Home` the segment's object id, the record's index, key id, tag, label and time; and into a `state.RecordFact` (version id, node id, kind).
- **Save before the first publish (L-12, LR-2, design 6.3).** For every segment this refresh will merge: its facts file, one copy, before it enters the seen set (M2R-9); then its seen row in `seen/xx`, and after the seen shards the `seen/tags` it changes (section 3.5). Slice 6 puts refused facts first and slice 5 the own record; slice 4 has neither. A failed save stops the refresh before anything is published (design 6.3). Under S4-7 nothing is saved and nothing new is merged (section 2.5).
- **Steps end at segment boundaries (LR-2).** A step is the next segments in a fixed order (ascending object id [judgement]) up to 16 records, and always at least one whole segment, so an import segment is one step (LR-2's residual). After each `tree.Merge`, publish the new snapshot, carrying the sentinel's verdict of section 3.2 step 3. Between steps, stop if the context ended (`Close`); the segments not yet merged are in the seen set and not in the tree, and are merged at the next refresh, or by Open's catch-up after a restart, since the cache key lists only segments the snapshot holds in full (LR-2).
- **The refused-version map** passed in each `tree.Input` is built from `refused` without the versions whose bases are unknown (the slice 3 note beside design 7.5). It is empty until slice 6.
- **Spill.** When `OverlayBytes()` passes 4 MiB (layout 2.2), `Spill` under the gate and publish the spilled snapshot, with the same verdict.
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: since commit `28908a5`, cut 4 of the layout's section 8, the cap is the tree's exported constant `tree.OverlayCap`, 1 MiB, not 4 MiB. So read "When a merge brings `OverlayBytes()` to `tree.OverlayCap`" for "When `OverlayBytes()` passes 4 MiB (layout 2.2)". The tree enforces nothing; the engine spills (the notes beside the layout's 2.2, the overlay, and section 8, item 4). `BenchmarkTreeMemoryAt200k` in `internal/tree` also spills at the cap during Open's catch-up, which merges in steps of at most 16 records and publishes nothing (the bullet "Open's catch-up" below), and holds the published snapshot through each spill of its session [repo: commit `28908a5`]. The agent that built cut 4 judged that without a spill at Open, a catch-up of more than about 8,000 records would hold the overlay past its cap until the first refresh [judgement]. Whether the engine spills during Open's catch-up is slice 4's to decide; this plan does not yet say.)*
- **Errors.** A `tree.ErrStore` from `Merge` or `Spill` publishes nothing new; the next refresh rebuilds (L-5) under LR-10's rule. The queries run outside the gate, so their `ErrStore` reaches the engine through `treeStore`: a failed `Read` sets the vault's atomic flag (section 2.4), and the next refresh, reading it, rebuilds under the same rule, waiting while any seen segment is missing (L-5; layout 7: "After an `ErrStore` from a query, the engine rebuilds at its next refresh") [judgement: the flag]. A `tree.ErrEntry` is a bug in the engine's copy and fails the refresh.
- **Open's catch-up** merges in steps of at most 16 records that may split a segment, since nothing is published or encoded until it ends (layout 5, "Open with the cache"; LR-2).

### 3.4 The cache, the history file and rebuilds

- **The key** (`tree.CacheKey`; design 6.2 with M2R-53 and the layout's notes). `Segments`: the seen segments the snapshot holds in full, ascending (LR-2). `Retirements`, `CountingRuns`, `Refused`, `Release`: the SHA-256 of the engine's encoding of each input, sorted; `CountingRuns` encodes the empty set until slice 6, so slice 6's first build rebuilds [judgement]. `Profile` and `Unicode`: `names.ProfileID` and `names.UnicodeTables()` (question Q11). `Code` is set by `Encode`. `StoreGen` and `StoreLen`: the history file's generation and `Log.Len()` after `Log.Sync`.
- **At Open.** `LoadCache` with `tree.Decode(r, max, st)` over an unbound `treeStore`, `max` 256 MiB [judgement; the cache is about 64 to 69 MB at the year scale, the layout review's NOTE on sizes]. Then compare the key with the inputs of step 6: rebuild when the retirements, counting runs, refused-version map, profile, Unicode tables or code version differ, or when the cache holds a segment the seen set does not (design 6.2 and M2R-53). A different release set does not force a rebuild. Then `OpenLog("tree.store", key.StoreGen, key.StoreLen)`, which cuts the file back to the length the cache names (L-6); a missing or shorter file, or `ErrLogDamaged`, means rebuild (layout 7). Any other error opening it, such as another process holding the file without write sharing on Windows, is retried up to 10 times, waiting 25 ms, doubling up to 400 ms, through `Options.Clock` (the numbers of `RenameWithRetry` [repo: `internal/platform/rename.go`], since design 2.1 gives the engine no edge to `internal/platform`); if it still fails, rebuild into a new generation (layout 4, Windows) [judgement: the engine cannot tell a sharing violation apart, so it retries every such error]. `ErrNewer` sets `StopStateNewer` and also means a rebuild into a new generation, the newer file left in place. A cache that loads as `ErrNewer` sets the same stop, and the session runs without it. Under S4-7 the cache is used when it loads and its key's other inputs match, with no catch-up and no rebuild for the segments that the seen set as loaded lacks (section 2.5). Bind the log (section 2.4). Then merge the seen segments the key does not list, in steps of at most 16 records (L-12). A seen segment missing from the folder is left unmerged and stays out of the key until it returns (LR-10); the sentinel reports it.
- **Rebuild** (layout 5, L-9): `CreateLog("tree.store", newGen)`, a `tree.NewBuilder` over it, `Builder.Add` with the entries of every seen segment, read and opened again, then `Finish(refused, release)`. A seen segment the Builder cannot read is recorded as not merged and merged when it is delivered again (LR-10).
- **When.** Open without a usable cache; at the next refresh after a `tree.ErrStore` from a merge, a spill or a query (L-5; section 3.3), which waits while any seen segment is missing and keeps the old snapshot meanwhile (LR-10); accepting the folder (L-10, 7.7 step 5). Slice 6 adds removing more than a quarter of the records (L-10).
- **Unpublish first (LR-13).** A rebuild during a session first publishes a placeholder snapshot: `Rebuilding()` and `ReportOnly()` are true, its tree is `tree.Empty` over a store that fails every read, and `Entry` on it answers with an error of class `wire.Waiting`. Only the `Builder` is then alive, not the old tree too (about 156 to 161 MiB otherwise, LR-13). `Read` of an `Entry` taken before needs no snapshot and goes on (S4-5, question Q13). The old generation stays open for snapshots still held, until `Close` (section 2.4).
- **The write policy (L-11, LR-10, M2R-39).** After `Log.Sync`, `SaveCache` with `Snapshot.Encode`: after a refresh, when 2,000 segments were merged or a spill happened since the last write, and not within an hour of it; at `Close`, when 200 were merged or a spill happened since; and at the next refresh or `Close` after a rebuild, a removal, or any change to the key's inputs (LR-10). `Close` never encodes a snapshot that holds part of a segment, which slice 4's publishing never makes (LR-2).
  *(Note beside the original, 2026-12-11, by an agent for the main Claude session: finding hostile/encode-past-decode-caps of slice 2's review. `Snapshot.Encode` now returns an error, and writes nothing usable, for a snapshot that holds more than one of `Decode`'s caps allows (the note of this date beside section 7 of `docs/design-m2-tree-layout.md`), so that it never writes a cache that every Open would refuse. `SaveCache` returns that error from its first pass and leaves the cache file as it was [repo: `internal/state/cache.go`], so the next Open starts from the older cache, or rebuilds without one. The engine reports the error and goes on [judgement]; only a vault far past the design's year reaches a cap.)*

### 3.5 Crash order, and what is saved before each publish

Design 6.3 with its notes, as slice 4 builds it. Every step can be repeated, so the next refresh repairs a crash between two writes.

| Operation | Order |
|---|---|
| Refresh | when a key file is recorded, its `keyfiles` copy, then `anchors`; when entries are trimmed (Rule D), `anchors`, then `keyfiles`; both before any segment of the refresh is judged or merged; each other device's facts file (one copy) before its seen row; the seen shards, then `seen/tags`, before the first publish; `timers`; the cache last, after `Log.Sync` |
| Unlock | the new file's `keyfiles` copy, then its `anchors` entry with its retirements and blocks, before its key judges a segment; then a refresh |
| AcceptFolder | key files written back (`PutNew`); the `keyfiles` copies of files newly recorded, then `anchors` in one write (set-aside list, accepted-gone marks); `accepted` (two copies), the new entries added to those pending; the seen shards with their gone entries, then `seen/tags`; rebuilt durable files and `RebuildManifest`; then the rebuild of the tree and its cache |
| Create | the key file (`PutNew`, create-only, F-154); then `keyfiles`, then `anchors` |
| While S4-7 holds | no durable file and no facts file; `timers` and the cache only (section 2.5) |
| A failed state write | stops the operation before it acts: nothing new is published (design 6.3) |

Before each published step, state holds every segment of the refresh in the seen set and every facts file. After a crash, Open finds seen segments that the cache does not list and merges them, so nothing is merged into a published snapshot that state does not remember (design 5.3 step 9).

**The pairs, and the repairs at Open.** A key is never recorded in `anchors` before its copy is in `keyfiles`, so a crash between the two leaves at worst a copy with no entry, which the next save of `keyfiles` drops [judgement]. Without that order, a crash after `anchors` records a replacement key and before `keyfiles` holds its file, followed by a rollback of `keys/`, would leave a current key with no copy anywhere: its password and the old key both refused, and nothing to write back. `seen/tags` is saved after the seen shards it goes with, so a crash leaves it behind them, never ahead. Open (section 3.1 step 6) repairs both directions, for damage and for crashes of earlier builds: an `anchors` entry whose copy is missing gets one from its file when the file is present, and is counted in `Status.KeyFileCopiesMissing` when it is not; a seen row whose sequence number is above its tag's highest merged number in `seen/tags` has its segment's seen list read again, and `seen/tags` is saved, so withholding (F-233) and slice 5's seen list (F-197) read current numbers [judgement].

## 4. Key files in slice 4

### 4.1 Reading and classifying

Each considered file in `keys/` (F-017; dot names are skipped by the store [repo]) is one of: not delivered (a correctly named file that does not hash to its name, F-018); too large or malformed; of another build (F-027) or for a newer reader (F-030); of another vault by its unverified header (F-171), ignored for unlocking, recording, Locked, forks and minWriter, and kept only for M2R-26's other-vault check; or of this vault, parsed (F-074 steps 1 to 3). A parsed file of this vault whose key id the ring holds is authenticated with `UnlockWithVaultKey` under the proven key or each candidate (F-079, F-073); `format` opens its `history` block and every `cutoff` block (F-080). One that fails under every candidate is unreadable, as is one whose key id the ring does not hold. A file F-076 refused the password slot of stays open to the recovery key (F-083). Not delivered, not ready and misnamed key files are retried and read again as segments are (section 3.2 step 1).

### 4.2 The key ring

Design 7.2. A key is **proven** when a key file whose header names its id authenticated under it on this device: from the keychain, the password, the recovery key, or a candidate checked so. A candidate that opens a frame of a segment or pack of its key id is proven too, since the frame authenticates under it (F-094, F-116) [judgement]. Other keys are candidates from the `history` blocks of recorded, not superseded key files of current keys. A proven key always wins, and conflicting candidates are each tried (M2-D42).

The cap of 8 unproven candidates per id (section 5.4 E) applies only after a new candidate has been tried: on a key file of its id when one is present, otherwise on a segment of that id that `segClass` holds as waiting or not authentic; one that opens becomes proven and is kept whatever the cap says, so eight wrong candidates listed first cannot push out the true one. Within the cap, candidates from files whose password slot the person's password opened come first, since only the person's password opens those slots, then the rest in the order first recorded; candidates past the cap are counted [judgement]. Keys are never saved (design 6.4).

### 4.3 Supersession, current and retired keys

- **Superseded (F-167, F-213; design 7.2).** Call an **edge** X → Y an authenticated key file of key X that lists Y in its `history` with a key under which a key file of Y authenticates (`OpenedKeyFile.Supersedes(g)` [repo]), or with a key equal, compared in constant time with `seal.Equal` (F-192), to the proven key held for Y [judgement]. F-213 supersedes through files that are themselves not superseded, which leaves a pair of files that list each other's keys undefined: a holder of the current key K2 can make a key K9 and write a K2 file listing K9 and a K9 file listing K2, both with real keys, and a pass that marks every such listing leaves no current key, for good, since `anchors.Superseded` only grows. So this plan fixes the computation (S4-8, question Q18) [judgement]:
  1. The **trusted keys** are the current keys state records, or, when it records none, the key the unlocker opened.
  2. Supersession starts from `anchors.Superseded` and runs in rounds over the authenticated files present and the recorded ones. In each round, every edge whose source key is not superseded at the start of the round supersedes its target, except an edge into a trusted key T from a key that T's own files reach through edges, which never counts. The rounds stop when one adds nothing.
  3. A file left unrecorded by section 5.4's budget supersedes, retires and proves nothing.

  So a pair or ring of files that list each other cannot supersede the key the device trusts, and the other keys in it are superseded by that key. A real key replacement still supersedes the old key: no file of the old key can list the new key with its real key, since the new key did not exist when those files were written and its holder does not give it away. A file of a key that the rounds leave not superseded, and that supersedes a key current before the pass, is a **replacement** (section 5.4 C). Each pass first runs the rounds over every authenticated file present, to find the replacements, before any file is recorded, so a replacement seen in the same pass as a flood of the old key's files supersedes that key first; the rounds then run again over the files recorded, and a file left unrecorded counts for nothing (point 3).
- **Current keys (F-213):** the header key ids of recorded, authenticated, not superseded key files of the vault, present or remembered. Two during an unresolved fork (F-085); the key to seal with, and `KeyForKeychain`, is the winner's (`format.KeyForkWinner`).
- **Retired keys (F-214):** recorded from current keys' files (history ids and `cutoff` retired lists) into `anchors.Retired`, never dropped, minus the current keys. Slice 4 records them; slice 6 judges segments by them (S4-2).

### 4.4 Anchors and keyfiles

An entry per authenticated, not superseded key file of the vault (F-081, design 6.2): SHA-256, `fileGen`, key id, key generation, `minWriter`, history key ids, each `cutoff` block's reading with its body hash (`format.Cutoff.BodyHash`, section 2.6), first-authenticated time, accepted gone. A copy of its exact bytes in `keyfiles`, which the engine loads only when it needs a copy (section 2.5). Never a number from an unverified header (F-081, `KeyFile.Unverified` [repo]). Section 5 decides which files are recorded. The **marks** are the highest `fileGen` and key generation over entries whose key is not superseded and whose file was not accepted as gone (design 7.1, M2-D22); the engine stores them in `anchors` [repo: `Anchors.MarkFileGen`, `MarkKeyGen`]. An entry accepted as gone counts again once a file with its SHA-256 is present.

### 4.5 The current key generation, Locked, and set-aside

- **Current key generation (F-221, M2-D23):** the smallest key generation among recorded, not superseded key files of current keys.
- **Locked, new key (F-082, F-224 without the hold):** a key file of the vault, not set aside, that the device cannot authenticate, with an unverified `fileGen` above the recorded mark or an unverified key generation above the current key generation. The reason is "weaker settings" when F-076 refused its password slot (F-191). Its Commit half is slice 5's, and Locked lasting through the hold slice 6's.
- **Locked, other build (F-165):** after the device has authenticated a key file of the vault, any key file refused by F-027, whatever its vault, since F-027 stops at the common header, which holds no vault id (design 7.1).
- **Set-aside (F-225).** Locked and the older-vault check ignore set-aside files; `Unlock` still tries them; one that authenticates leaves the list. Slice 4 makes entries only for files present and delivered, by SHA-256 (7.7 step 3), files refused by F-027 included whatever their vault, within the budget of section 5.4. At each acceptance, the entries not flagged "absent when set aside" whose file has left the folder are dropped, so the budget counts files present, and rounds of planting and accepting cannot fill the list for good; a file planted again then Locks again until the next acceptance (S4-12, question Q20) [judgement]. Entries for absent hold triggers, and their lapse (M2R-7), are slice 6's.

### 4.6 An older vault and the stored-copy unlock

F-223 and design 7.1: while the highest `fileGen` or key generation among the authenticated, not superseded key files present in `keys/` is below the mark, the device writes nothing and Status shows `OlderVault`. A correctly named key file listed but not delivered counts as present for 24 hours after its first sight, then as missing (M2-D64); the clock of a recorded key file is protected, so junk planted elsewhere cannot keep it from running (section 5.7). The state ends when a file that reaches the mark is present again, or when the person accepts the folder. The stored-copy unlock of section 3.1 step 5 opens into it (F-213, M2R-33). `OlderVault` says whether the newest key file of a current key has left the folder, so accepting would write it back (design 5.8).

### 4.7 Unlock

Design 7.7, "Unlock": try the unlocker on the key files the device cannot authenticate yet, highest `fileGen` first, set-aside files included, within F-077's caps. When the only files it could try are not delivered, return an error of class `wire.Waiting`, not `format.ErrUnlock` (M2R-21). After a success: the key-file pass, the `keyfiles` copy and then `anchors` saved (design 6.3; section 3.5), then a refresh, which merges the segments that were waiting for that key (F-187) and tries the not-authentic ones again (M2-D52). Under S4-7 the pass and the refresh run in memory, and nothing is saved (section 2.5).

### 4.8 PlanAcceptFolder and AcceptFolder

**PlanAcceptFolder** (design 7.7) reports the recorded marks and the folder's; the seen segments missing or changed; the key files that cannot be authenticated, each with its reason; the newest key file of each current key that left the folder, marked "to be written back under another name" when its name holds other bytes (M2R-6); the damaged durable files, `accepted` included, with what accepting rebuilds and what is lost, for which it loads every `own` file the manifest names; and the nodes that hold a version the acceptance drops, read from the dropped segments' facts files, any of which may show an older version again as a conflict copy (M2R-48) [judgement: a superset, since telling which ones would need a trial merge]. It returns `ErrOtherVault` when the folder holds a different vault (M2R-26). The plan's digest covers all of it.

**AcceptFolder(u, plan)** (design 7.7 with M2R-5 to M2R-9; F-226), in order:

0. A keychain key gives `ErrFreshUnlock` (design 7.7). Plan again; a different digest gives `ErrPlanChanged`; another vault gives `ErrOtherVault`. Nothing is written in any of these.
1. **Authenticate `u`** against the files present and the `keyfiles` copies; a file "opens" when it authenticates under any key `u` yields: its proven key and the history keys of the files it opens, as section 3.1 step 5 treats a password. It must open a file of a current key, else `ErrStaleKey` (5.2 step 4); but a password or recovery key that opens nothing while a correctly named key file with a higher `fileGen` is still arriving gives an error of class `wire.Waiting` instead, as section 3.1 step 5 says (M2R-21's reason). Only when `anchors` must be rebuilt, because both copies are damaged or it is missing while the manifest names it (M2R-25): a `keyfiles` copy that `u` cannot open, whose header key generation is above that of every file `u` opens, gives `ErrStaleKey` and changes nothing (M2R-5, with the slice 1 note beside step 1). Then `anchors` is rebuilt under section 5's rules, recording in this order: the files whose password slot `u` opened; then every `keyfiles` copy, which was authenticated before and recorded within the budget; then the other files present, by ascending `fileGen` and object id; each authenticated again. So a flood of the current key's files at `fileGen` 0 cannot crowd out the device's own copies and the retirements and blocks known only from them [judgement].
2. **Write back** each current key's newest authenticated key file that has left the folder, or whose correct name has held other bytes past the 24-hour rule (M2R-6): its exact bytes from `keyfiles`, with `PutNew(KindKey, "<fileGen>-<hash32>.cck")`. On `ErrNameTaken`, `"<fileGen>-<hash32>-restored-<k>.cck"` for k from 1 to 16, the first `PutNew` accepts [repo: the store accepts such a one-part name]; readers take it by content (F-015's note, F-019). If none is accepted, `ErrWriteBack`, and nothing else changes (M2-D55, M2-D71). Anyone who can write the folder can work these 16 names out from the listing and take them in advance; question Q19 proposes unpredictable names, which needs a note beside F-226 and M2R-6, and R6 states the residual until then.
3. **Set aside** every key file present that cannot be authenticated and would Lock, by SHA-256, with the date and a reason code: every such file of the vault (F-082, F-224, F-191), and every file refused by F-027 whatever its vault, as F-165 says, since its vault cannot be read. Drop the entries not flagged "absent when set aside" whose file has left the folder (section 4.5, S4-12). `ErrSetAsideFull`, changing nothing, past the budget of section 5.4. Hold triggers and R7-18's files are slice 6's.
4. **Mark accepted gone** every `anchors` entry whose file is gone from the folder or counts as missing (design 7.1).
5. **The `accepted` list (M2R-9).** Load the entries still pending and add this acceptance's to them; never replace them, since F-226 keeps each entry "until the caller confirms" it. Own versions first within this acceptance's entries: those of this device's published own segments that are no longer in the folder, from the own lines and their facts files (question Q9). Then the versions of the seen segments this acceptance drops, from their facts files. One entry per version id and one `Unknown` entry per segment, so an acceptance repeated after a crash partway through step 6 lists both rounds once each. A missing or damaged facts file of a dropped segment puts the segment in `Unknown` with its tag and sequence number (M2R-9's residual), as does the budget of section 5.7, which pending entries count toward. `SaveAccepted`, two copies, before the seen set changes. When `accepted` itself loaded as damaged, it is rebuilt from this acceptance's entries alone, and the entries not yet confirmed are lost, which `PlanAcceptFolder` says.
6. **Reset the seen set** to the accepted segments present. The rows of dropped segments become gone entries that keep their chain fields (M2R-8). The tree is rebuilt, unpublishing first (L-10, LR-13).
7. **Rebuild damaged durable files** by design 7.7's table, with one row added: `keyfiles` with exactly the copies of the files that `anchors` records under section 5's rules, taken from the files present (a superseded key's files get none, Rule A), so the rebuild stays within the budget; `seen/xx` and `seen/tags` by step 6; `own` as a fresh tag, written with `SaveOwnChain` (a tag from `Options.Source`, sequence 1, a zero previous hash); `refused` as empty until slice 6 judges the refused segments present again [judgement]; `accepted` by step 5, what is lost being the entries not yet confirmed (the row design 7.7's table, written before M2R-9, lacks). Then `RebuildManifest`.
8. **Keep** every retirement, superseded key, recorded block, own and refused record (step 6 of design 7.7; R7-5). Ending the hold is slice 6's.
9. **Persist** in the order of section 3.5 and return the `AcceptResult`. `PendingAccepted` returns the stored list after a restart, and `AckAccepted` removes the entries the caller confirms (M2R-9).

### 4.9 Segments under retired keys

In slice 4 a segment under a retired key that the device holds (a `history` key) and that is not yet in the seen set waits, counted in `Status.Waiting` with its first-seen time in `timers.WaitingForKey` under the retired key's id, and kept in `segClass` with its chain fields, which withholding uses. One merged before stays merged (S4-2). The golden vault `vault-replaced-key` opened with its second key therefore shows its two first-key segments waiting until slice 6 accepts them through their run (design 7.3, last paragraph) [judgement].

## 5. The budget decision for anchors and keyfiles

### 5.1 The question

`anchors` and `keyfiles` gain an entry and a copy for every key file that authenticates (design 6.2), and whoever holds a key the device holds can write as many key files of that key as it likes. A `Save` over a state cap fails with `ErrOverCap`, which stops the refresh (the caps comment in `internal/state/codec.go` [repo]), so such a flood would stop the device. The slice 3 review (finding fitness/retired-key-holder-fills-capped-files, MAJOR, "partly settled") put a budget in the note beside design 6.2 and left a residual open: for each superseded key id, the 16 newest files by `fileGen`; but 16 key files of 4 MiB (F-086) pass `keyfiles`' 64 MiB cap [measured on slice 3's codec: 67,108,932 bytes], and `anchors`' 64 MiB holds the readings of about 16 such files [repo: `codec.go`].

### 5.2 What each decision reads

| Decision | Reads | Source |
|---|---|---|
| marks, and so an older vault | the highest `fileGen` and key generation over entries not superseded and not accepted gone | F-081, F-223, design 7.1 |
| current key generation, and so Locked and the hold | the smallest key generation over not superseded files of current keys | F-221, F-224, F-220 |
| effective minWriter, key-file half | the highest `minWriter` over not superseded files | F-189 |
| fork winner: the key to seal with and `KeyForKeychain` | the highest (`fileGen`, SHA-256) among not superseded files | F-085 |
| counting blocks | blocks a not superseded file of a current key carries, present or recorded | F-215 |
| retirements | `history` and `cutoff` retired lists of current keys' files, and the recorded ids | F-214, R7-5 |
| supersession | `history` of not superseded files, with the files of the superseded key | F-167, F-213 |
| the key ring | `history` blocks of not superseded files of current keys | design 7.2 |
| stored-copy unlock, write-back | copies of current keys' files | F-213, F-223, F-226 |
| M2R-5's refusal | the header key generation of `keyfiles` copies above every file `u` opens | F-226 |

Two facts follow. A file of a superseded key is an input to none of these, except as the object of supersession, which is recorded by key id. And a history key exists only inside a file's sealed `history` block: state may hold no key (design 6.4), so a key file's copy is the only place a history key survives a restart once the file leaves the folder.

### 5.3 The starting proposal, tested

The main session proposed: (a) a key file whose header names a key id recorded as superseded is not recorded in `anchors` or `keyfiles`, only counted in a Status fact, with its object id remembered in a bounded rebuildable list so it is not authenticated again; (b) for each current key, `anchors` keeps entries for the newest 16 key files by `fileGen` and `keyfiles` a copy of the newest one only.

**(a) holds.** By the table, such a file changes no decision: marks, minWriter, forks and copy-forward skip superseded files (F-167); retirements come only from current keys' files (F-214); counting needs a current key's file (F-215); the key ring takes only not superseded files' histories (design 7.2). F-213's supersession is sticky and kept by id. A file of a key that is retired but whose files were never seen is superseded the moment it authenticates under the `history` key, by F-167's own test, so (a) covers it too. The remembered list need not be a state file: `Open` reads every key file anyway (design 5.4.1), and authenticating one under a held key costs one key derivation and the opening of at most 4 MiB of sealed blocks, about what reading it costs [judgement]. A per-session set by object id, bounded by the files listed in `keys/`, is enough.

**(b) does not hold.** Today no entry of a current key is ever dropped: an entry counts "whether that file is still in the folder or only remembered" (F-215). Under (b), a holder of the current key, the gap design 7.1 leaves to M7, gains powers it does not have today:

1. **Counting (the known concern).** The current key K2's file F5 (`fileGen` 5) alone carries block B, whose run accepts merged segments under K1. The holder writes 16 files of K2 with `fileGen` 6 to 21 and no B. F5's entry is dropped, B is carried by no recorded file of a current key, its run stops counting, and slice 6 judges those segments again and refuses them: they leave the view on every device (F-219).
2. **The current key generation (M2-D23).** K2's real files have key generation 2. The holder's 16 newer files claim 2^32 − 1. The smallest over recorded entries becomes 2^32 − 1, so the owner's replacement key file K3 (generation 3), unreadable here, neither Locks (F-224) nor starts the hold (F-220), and the holder's segments under K2 written after the replacement merge: R7-4's protection is gone. F-082 still Locks if K3's `fileGen` is above the mark, unless the holder also used `fileGen`s near 2^63 (design 7.1's first gap), which under (b) is exactly what keeps its files the newest. This is the case F-221 chose "the smallest" to prevent.
3. **History keys (design 7.2, 6.4).** `keyfiles` keeps only the newest copy. The holder writes a newer K2 file whose `history` block lists no K1 (or a wrong key for it) and removes the real K2 file from the folder, which anyone who can write the folder can do. After a restart, the only K2 sources are the holder's file and the newest copy, also the holder's: K1's key is lost on this device, every K1 pack and segment waits for its key (F-187), and a rebuild drops their versions from the view (LR-10). The same eviction loses the stored copy that the person's password opens (F-213's stored-copy unlock) and makes accepting the folder write back the holder's file (7.7 step 2).
4. **The effective minWriter (F-189), a forward risk.** Newer files with `minWriter` 1 would evict one with a higher `minWriter`. No build of format 0 can write a higher one (design 4.10), so this waits for a later format.

Keeping a union of block readings by body hash, apart from the entries, fixes failure 1 only. Failures 2 to 4 would need the extremes of each key kept as well, and history keys cannot be kept outside the files at all. So no file of a current key is evicted.

### 5.4 The rule (S4-1)

- **A. Superseded at first sight: recorded nowhere.** A key file that authenticates and whose key id is superseded, by `anchors.Superseded` or by the files present (section 4.3), gets no entry and no copy. Status counts such files present (`SupersededKeyFiles`, warn-only), and a per-session set by object id, dropped when the file leaves the listing, keeps the engine from authenticating it again. As adopted from the main session's proposal, with the list in memory.
- **B. Current keys: no eviction.** Every recorded entry and copy of a not superseded key stays while that key is current.
- **C. A budget, fail closed, that a key replacement always passes (S4-9).**
  - *Files and bytes.* Recorded key files of not superseded keys are at most 1,024 files and 4 MiB of key-file bytes in total [judgement: 1,024 files is about 20 years of weekly password changes under one key, a real key file is a few KiB, and the bytes are sized against the memory budget, not against state's caps (section 5.5)].
  - *Ids.* The history and retired ids that the recorded entries of the keys current now list, each counted once, are at most 16,384; ids recorded from files of a key superseded since then stay recorded (F-214) but stop counting. And no file but a replacement may take `anchors.Retired` or `anchors.Superseded` past 49,136 ids: state's cap of 65,536 [repo: `maxKeyIDs` in `internal/state/codec.go`] less a reserve of 16,400 ids, room for 16 replacements of 1,025 new ids each [judgement].
  - *What is refused.* A newly authenticated file of a not superseded key whose recording would pass any of these is not recorded: no entry, no copy, no retirement, no supersession, no candidate keys, no blocks.
  - *A replacement is always recorded.* A replacement (section 4.3: a file of a key the rounds leave not superseded, which supersedes a key current before the pass) is recorded whatever these budgets say, checked only against state's caps. Recording it supersedes the old key, whose files then fall under Rule D and whose ids stop counting, so it ends a flood of the old key's files. Draft 1 checked the id caps on replacements too: since no supersession shrinks either list (F-214: "never drops one"), 16 key files of the current key with 1,024 random history ids each, about 53 KB a file and far inside the file budget, would have filled both lists and made every later replacement unrecordable on every device, the stolen key staying current.
  - *Order.* Within one pass, the replacements among the authenticated files present are found first (section 4.3) and recorded first; then the other files, in this order: the files whose password slot the person's password opened, then by ascending `fileGen`, then object id [judgement]. A keychain or recovery-key unlock has no file of the first kind: a keychain key opens every file of its id, and a recovery slot can be copied byte for byte into a forged file of the same key (F-062).
  - *The stop.* While any authenticated file of a not superseded key is unrecorded, writes stop (`StopKeyFilesOverBudget`, question Q2) and Status counts it (`KeyFilesOverBudget`); reading and merging go on with the recorded inputs. The way out is the owner's key replacement, which this rule records, and M7 must let `replace-key` write while this stop holds, as M2R-32 asks for F-189 and F-036.
- **D. Superseded keys' earlier entries: trimmed.** When a key becomes superseded, its entries and copies are cut to its 16 newest files by `fileGen` (the slice 3 note beside 6.2), and the entries and copies of all superseded keys together are kept to 1,024 files and 2 MiB of key-file bytes, the files of the oldest superseded keys (lowest key generation, then lowest `fileGen`) dropped first [judgement]. No decision reads them (section 5.2); retirements and supersessions stay recorded by id (R7-5).
- **E. Companions.** At most 8 unproven candidate keys per key id in the ring, ranked as section 4.2 says; a candidate proven on a key file or a frame is kept whatever the cap says, and the rest are counted. At most 16,384 set-aside entries, counting files present only (section 4.5), `AcceptFolder` refusing with `ErrSetAsideFull` past it (section 4.8) [judgement].

### 5.5 Why both files stay under their caps

From `encodeAnchors` [repo: `internal/state/kinds.go`], an entry costs 79 bytes, plus 16 per history id, plus 57 + 16r + 60n per `cutoff` block of r retired ids and n runs. The key file it records holds at least 395 bytes besides its history entries and its `cutoff` blocks (a header of at least 85 bytes, two slots of 93, a `keycheck` block of 77 and a `history` block of 47 before its entries), then 52 bytes per history entry and 83 + 16r + 60n bytes per block, at least 99 since a block retires at least one key (F-051, F-056, F-060, F-061, F-064, F-066, F-072; F-046's 40 bytes per sealed value) [repo: `kfEncodedSize` in `internal/format/keyfile_encode.go`; the retired count of 1 to 1,024 in the specification's `cutoff` table; draft 1 read 99 + 16r + 60n]. So **an entry is always smaller than its key file**, and a copy costs its length plus 4. Then:

- `anchors`: under 4 MiB (B, C) + 2 MiB (D) of entries, plus at most one replacement recorded past C (at most 4 MiB, F-086); at most 2 × 65,536 × 16 bytes of ids, 2 MiB, of which floods can fill at most 1.5 MiB; 16,384 set-aside entries of 58 bytes, about 0.9 MiB: about 9 MiB with no replacement of the largest size, 13 MiB with one, of the 64 MiB cap, leaving room for slice 6's hold triggers. At most 2,049 entries of the cap's 4,096.
- `keyfiles`: at most 10 MiB plus 4 bytes per copy, of 64 MiB; at most 2,049 copies of 4,096.
- **Memory.** The engine keeps `anchors` in memory from Open, its decoded form about its encoded size [judgement], and loads `keyfiles` only to try stored copies, to add or trim a copy, to write a file back and to rebuild, dropping it afterwards (section 2.5). A key-file pass holds one opened key file at a time (section 2.3). So a holder of the current key who fills Rules C and D costs this device about 9 MiB held and about 6 MiB more while a copy is added, against the margin of about 12 to 15 MiB that the owner's measure leaves (the note beside 13.2, question 6) [judgement]; a vault without such a flood, a few hundred KiB. `BenchmarkMemoryAt200k` measures the flood (section 6.11). Draft 1's 32 MiB and 8 MiB, sized against state's caps, would have let that holder push every Open past the 150 MiB.

A holder of a retired key changes neither file (A). A holder of a current key reaches C, and the device then stops writing but records nothing past it except a replacement, so no Save reaches a cap.

### 5.6 What the rule keeps, and its residuals

It keeps every input of section 5.2 that can change a decision while its key is current, including every `cutoff` reading, the extremes of each key and every history key. Residuals:

- **R1.** A holder of the current key can stop this device's writes by passing C, as it already can with one key file whose `minWriter` is above every build (M2R-32). It cannot keep its key current: the owner's replacement is recorded past C, and the replaced key's ids stop counting (Rule C). The way out of the stop is that replacement, which M7 writes.
- **R2.** Past C, a real key file of the current key that is not a replacement is not recorded: a new `cutoff` block in it does not count, so segments only it accepts stay waiting or refused, never deleted (F-022), until it counts (F-219); its history keys are not used, so segments under them wait; its `fileGen` and key generation do not raise the marks. A key replacement is always recorded. Which real files a device records past C depends on the order it saw them, so two devices can record different files, hold different counting blocks and show different trees until the stop ends [judgement]. During a key fork, an unrecorded file of the other branch leaves that key not current on this device, and its segments wait [judgement].
- **R3.** Within C, a holder's planted blocks count, as today: design 7.1's planted-block gap, M7's.
- **R4.** D drops older files of old keys: `doctor` shows fewer of them, and if both copies of `anchors` and `keyfiles` are damaged, a retirement known only from a dropped copy is lost (design 7.7's table already states that residual for `keyfiles`). F-168 keeps every retired id in the replacing file's own `history`, and F-069 copies blocks forward, so a correct writer's newer file carries them [judgement].
- **R5.** A holder of a retired key can still make each `Open` read and authenticate its files, bounded by the files present in `keys/`, each at most 4 MiB (F-086), one at a time: a cost in time, not state or memory (section 2.3).
- **R6.** Someone who can write the folder, with no key, can plant more unreadable key files than the set-aside budget, all present at once. Accepting the folder then refuses (`ErrSetAsideFull`) and the device stays Locked until the files are removed by hand; `doctor` lists them (M4). Since an acceptance drops the entries of files that have left (S4-12), rounds of planting and accepting no longer fill the list, but each file planted again Locks again until the next acceptance. And the 16 restored names of F-226 can be worked out from the listing and taken in advance, so the write-back fails (`ErrWriteBack`) and the older-vault state lasts until the junk is removed by hand (question Q19).
- **R7.** Each flood by a holder of the key current at the time adds up to 16,384 ids that are never dropped (F-214). Rule C's reserve keeps room for 16 replacements of 1,025 new ids whatever the floods; replacements that themselves add more new ids than that, past state's cap, could not be recorded, and the device would stay on the old key with writes stopped [judgement: no real replacement lists 1,025 new ids].
- **R8.** Files planted with no key cost time, not memory: past the caps of section 5.7, key files and delivered segments that cannot merge are counted, not kept, and read again at each full listing. The `keys/` listing itself is held whole while `store.List` returns it, unless the store lists in batches (question Q21).
- **R9.** A holder of the current key can grow the seen set, and with it memory, past the budget with many small segments, as it can with any data it writes: `seen/tags` is bounded (section 5.7), the seen set is not, at 96 bytes a segment (LR-16) [judgement].
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. Read "at 48 bytes a segment in memory (the main session's decision D2 of 2026-12-10, section 2.3's `seenSet`)" for "at 96 bytes a segment (LR-16)"; the risk stands, at half the rate.)*

### 5.7 Other budgets slice 4 enforces, and those left open

- **`accepted`** (the slice 3 note beside 6.2): past 2^22 versions, the overflow is recorded per segment in `Accepted.Unknown`, at most 2^20 segments [repo: `codec.go`]. Entries still pending from earlier acceptances count toward both, since an acceptance adds to the list (section 4.8 step 5).
- **`timers` (S4-10).** Its cap is 2^20 per kind [repo], and anyone who can write the folder can fill the not-delivered list with junk at well-formed names, which never hashes and so never clears while its name stays (F-018). Draft 1 kept the oldest 65,536 times of each kind whatever they were for, so junk planted first would have kept a seen segment truncated later, or junk at the newest key file's name, from ever getting a time: report-only and an older vault would never come, against F-222 and the owner's question 5. So:
  - **Protected clocks** never give way to unknown names: the not-delivered time of a seen segment and of a recorded key file, the clocks that decide report-only and an older vault. They are bounded by the seen set and by Rule C, and kept up to state's cap. One that cannot be kept, past that cap, counts as past its grace [judgement].
  - **Other entries**, unknown names and the other kinds, share up to 65,536 entries of each kind, keeping the oldest first-seen times and dropping the newest first; the rest are counted in `Status.Overflow` without a time until room frees [judgement].
- **`seen/tags`:** at most 2^18 tags [judgement; state's cap is 2^19, repo: `maxSeenTags`], keeping the tags merged most recently, which its stored order allows (slice 3 review, fitness/seen-tags-has-no-recency), the rest counted in `Status.Overflow`. A tag dropped loses its withholding check and its highest merged sequence number, which slice 5's seen list then leaves out, so other devices' withholding check learns nothing about that tag from this device [judgement]. Without this budget, a holder of the current key with about half a million tiny segments of fresh tags would make `SaveSeenTags` fail with `ErrOverCap`, and every later refresh that merges a new tag would fail, stopping merging for good.
- **The engine's per-file tables (S4-11).** `keyPass` keeps at most 65,536 rows, recorded files first, then correctly named ones by descending `fileGen`, then the rest; `segClass` at most 65,536 rows [judgement for both]. Past them a file is counted in `Status.Overflow`, its class still folded into the pass's results (Locked, an older vault), and read again only at each full listing and when the keys held change (R8).
- **Left open, slice 6's:** the `refused` budget, with the residual of the slice 3 note (65,536 small refused segments reach the count cap at about 13 MB); the hold's triggers (`maxTriggers` 65,536 [repo]), since planted unreadable key files each start or join the hold.
- **Slice 5's:** at most 16 abandoned own lines per sequence number (the slice 3 note beside 4.9).

### 5.8 Notes for the main session to write if it adopts the rule

- Beside design 6.2's slice 3 budget note: Rules A to E, with Rule C's replacement rule and reserve, the arithmetic and memory of section 5.5 and the residuals R1 to R9, ending the "Residual, not yet decided". Beside 6.2's `timers` row: the protected clocks of section 5.7; beside its `seen/tags` row: the budget of 2^18 tags.
- Beside design 4.1 and 4.2: `StopKeyFilesOverBudget`. Beside 5.8: the facts `SupersededKeyFiles`, `KeyFilesOverBudget`, `Overflow`, `KeyFileCopiesMissing`, `LastStateWriteFailure` (M2R-55), `Rebuilding` and `StaleStoreFiles`.
- Beside design 6.1, "Versions", and 6.3: S4-7, if question Q17 agrees.
- Beside design 7.2 (M2-D42): at most 8 unproven candidate keys per id, a candidate proven on a frame of its key id, and candidates from password-opened files first; and the rounds of S4-8, with a note beside F-213 in the specification (question Q18).
- Beside design 7.7 step 3 and F-226: the set-aside budget, `ErrSetAsideFull`, files refused by F-027 set aside whatever their vault (F-165), and the entries of files that left dropped at the next acceptance (question Q20); beside 7.7's table, the `accepted` row of section 4.8 step 7.
- Beside F-226 and the M2R-6 note: unpredictable restored names, if question Q19 agrees.
- Beside F-213 in the specification: past the budget, an authenticated file of a new key during a fork does not make its key current (R2).
- Beside design 1.4's M7 item, M2R-32's list: `replace-key` must also write while `StopKeyFilesOverBudget` holds.

## 6. Tests

Every test is written first and seen red for the right reason, a missing behaviour and not a compile error (design 11.2), then green. Its doc comment cites its rules on a `Rules:` line and ends with its `Break it by:` line (CONTRIBUTING.md). Every test in `internal/engine` cites at least one rule (`TestRuleCoverage` [repo]).

**The citation rule of this slice.** A test whose main rule still has a line in `ci/rules-later.txt` (F-082, F-165, F-189, F-212, F-222 to F-226, and slice 2's F-200, F-202, F-203 and F-207, section 1.3) cites only the other rules it checks, and the slice that removes that line adds the citation (the comment above F-222 in `ci/rules-later.txt`). The table names, for each such test, the rule a later slice adds. Each test cites only rules whose lines are gone by the end of its own sub-step (section 7). Three citations are weak, and question Q7 asks about them.

"Red first" says what the code looks like when the test first runs. Where it says "the guard not yet written", the red is the same as the break.

### 6.1 Below the engine

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `internal/format TestCutoffBodyHash`: the hash of each opened block equals the SHA-256 of its stored body, blocks come in ascending hash order, and a caller-built block reports none | F-169 | `BodyHash` returning a zero hash and true | return the hash of the block's plaintext instead of its stored body |

### 6.2 Creating and opening

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestCreateNeedsReadBack`: `Create` writes nothing until two different groups are confirmed; a wrong group confirms nothing (design 11.6) | F-142, F-143 | `Create` writing at once | in `ConfirmGroup`, record a wrong group as confirmed |
| `TestCreateRefusesNonEmptyKeys`: `ErrNotEmpty` for a considered file in `keys/`; a dot file does not count | F-084, F-016 | `Create` without the listing | drop the `List(KindKey)` that `Create` makes before writing |
| `TestOpenWaitsForKeyFiles`: joining, with no `keys/`, an empty one, or only files not delivered, gives class `wire.Waiting` (design 5.2 step 9); a correct new password typed while its key file is still arriving gives `wire.Waiting`, not `format.ErrUnlock` (section 3.1 step 5, M2R-21's reason); a device whose state records the vault does not wait here (`TestOpenCurrentKeyFileGone`) | F-018, F-023 | format's own error passed through | return the parse error of a key file that does not hash to its name |
| `TestOpenRefusesLayout`: `ErrLayout` naming `KEYS/`, a link in place of `packs/` and a file named `log`; `keys/` beside `Keys/` opens normally on a disk that tells case apart, as the store's `caseSensitive` helper decides [repo]; in a session, `StopLayout` and no report-only (design 11.6, M2R-31, the slice 1 notes) | F-198, F-011 | `Open` without `CheckLayout`, which then waits | remove the `CheckLayout` call at the start of `Open` |
| `TestOpenRefusesOtherBuildVault`: `ErrOtherBuild` when every key file is of another minor and none was authenticated before; with an earlier authenticated file, it opens with Locked "other build" (design 11.3; slice 5 adds F-165) | F-164, F-027 | `Open` returning `format.ErrUnlock` | return `ErrOtherBuild` without loading `anchors` (the second case fails) |
| `TestOpenRefusesOlderKey`: a keychain key or an old password that opens only a superseded key's files gives `ErrStaleKey` (design 11.6) | F-213, F-167 | `Open` accepting any file that opens | skip the superseded check on the files the unlocker opened |
| `TestOpenCurrentKeyFileGone`: a keychain key whose key file left the folder opens through `keyfiles` as an older vault; a copy whose file is listed but not delivered opens waiting for 24 hours, then older; and the same when that not-delivered newest file is all `keys/` holds, and with an empty `keys/` (older at once), never `wire.Waiting` for a device whose state records the vault (design 11.6, M2R-33; slice 5 adds F-223) | F-213, F-018 | `Open` giving `ErrStaleKey`, or waiting | do not try the `keyfiles` copies when nothing present opens |
| `TestOpenChoosesVaultWhenJoining`: with key files of two vault ids, a password opens its own vault's group, and a recovery key picks by fingerprint (design 5.2 step 3) | F-171, F-077, F-146 | trying the first group only | try the unlocker only on the group of the first key file listed |

### 6.3 Key files, anchors and the budget

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestAnchorsOnlyFromAuthenticated`: a forged higher header is not recorded; a real password change is; a superseded file never raises the marks (design 11.3) | F-081, F-167 | the recorder taking the unverified header | take `FileGen` from `KeyFile.Unverified` when recording an entry |
| `TestBelowFloorKeyFileNotRecorded`: a file whose password slot F-076 refused is not recorded, and is once the recovery key authenticates it. Scenario: SC-04 | F-083, F-081, F-076 | as above | record such a file from its unverified header (design 11.2's break) |
| `TestForeignVaultKeyFilesIgnored`: another vault's key file with huge numbers causes no Locked and no record (design 11.3; slice 6 adds "no hold") | F-171 | no vault-id filter | drop the vault-id filter before the Locked check |
| `TestLockedByHigherKeyGeneration`: an extra current-key file claiming a huge key generation does not hide an unreadable file of a higher real generation (slice 6 adds F-224) | F-221, F-081 | the largest generation used | compute the current key generation as the largest |
| `TestLockedByUnreadableNewerKeyFile`: an unreadable key file of the vault whose unverified `fileGen` is above the mark while its key generation equals the current one, as on the other side of a key fork, shows Locked, merged segments still read, and nothing is recorded (design 11.3; slice 5 adds Commit and F-082) | F-081 | Locked judged from the key generation only | compare only the unverified key generation with the current one when deciding Locked |
| `TestKeyFileMinWriterStopsWrites`: a key file of `minWriter` 2 (`format.TestOnlyEncodeKeyFileWithMinWriter`) sets `NeedsNewer` and `StopNeedsNewerWriter`; a superseded one does not (F-167), nor another vault's (F-171) (design 4.10, 12 item 4; slice 5 adds F-189) | F-167, F-171 | `minWriter` not read | take the key-file half of minWriter over every authenticated file, superseded ones included |
| `TestSupersessionIsPermanent`: a key stays superseded after its superseding file leaves the folder; a history entry with a wrong key supersedes nothing; one equal to the proven key does | F-213, F-167 | supersession from files present only | ignore `anchors.Superseded` when computing supersession |
| `TestSupersessionCycle`: a K2 file and a K9 file that list each other's keys, and a ring K2, K8, K9, leave the trusted K2 current and the others superseded; a later real replacement K3 still supersedes K2 (S4-8) | F-213, F-167 | both keys superseded | let an edge into a trusted key count whatever that key's files reach |
| `TestKeyRingHistoryCandidates`: two history blocks give two keys for one id; a key file of that id authenticates under the right one, which becomes proven and wins; at most 8 unproven candidates are kept; a ninth that opens a waiting segment's frame is proven and kept although eight wrong ones came first; candidates from a password-opened file rank first (section 4.2) | F-064, F-073 | one candidate kept | keep only the first history key seen for an id |
| `TestKeyForkCurrentKey`: during an unresolved fork, `KeyForKeychain` gives F-085's winner | F-085 | the first current key | choose the winner by key id instead of `format.KeyForkWinner` |
| `TestOlderVaultUndeliveredKeyFile`: a listed key file not delivered counts as present for 24 hours, then as missing, and the older vault shows (design 11.6; slice 5 adds F-223) | F-018, F-081 | present for ever | count a listed, not delivered key file as present whatever its first-seen time |
| `TestSupersededKeyFilesNotRecorded`: 100 files of a superseded key leave `anchors` and `keyfiles` unchanged, are counted in Status, and are not authenticated again in a refresh (Rule A) | F-167, F-081 | recording them | record an entry and a copy for a file whose key is superseded |
| `TestCurrentKeyFilesKeptWhileCurrent`: with 20 files of the current key, the oldest of which alone carries a block, the smallest key generation and the history entry of an old key, after a restart with that file gone: the block's reading is still recorded, the current key generation is still the smallest, and a key file of the old key still authenticates (Rule B; section 5.3's failures 1 to 3; slice 6 adds that the block counts) | F-221, F-085, F-081 | the starting proposal | keep only the 16 newest entries and the newest copy of a current key |
| `TestKeyFilesOverBudget`: past a test-lowered file or byte budget, the next current-key file is not recorded, writes stop, Status counts it; a key replacement is still recorded and ends the stop (Rule C) | F-081, F-213 | eviction of the oldest | check the budget before applying the new file's supersessions |
| `TestReplacementRecordedPastIDBudget`: 16 files of the current key K2 with 1,024 history ids each fill the id budget; the owner's replacement K3 is still recorded, K2 becomes superseded and its ids stop counting, writes resume, and a K2 segment written afterwards waits (S4-2); the same with K3's file arriving in the same pass as the flood, and on a device that recorded a flood of the old key K1 while offline (Rule C) | F-213, F-081 | the replacement refused | check a replacement's ids against Rule C's 16,384 like any other file's |
| `TestSupersededEntriesTrimmed`: when a key becomes superseded, its entries and copies are cut to 16, and old keys' to the total (Rule D) | F-213, F-167 | no trim | skip the trim when a key becomes superseded |
| `TestUnlockWaitsForArrivingKeyFile`: with only not-delivered files to try, `Unlock` gives class `wire.Waiting` (M2R-21) | F-078, F-018 | `format.ErrUnlock` | return `format.ErrUnlock` when no file opens |

### 6.4 Listing and identification

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestNotDeliveredReportedAfter24h`: nothing at 23 hours, reported at 24, with the fake clock; retried with back-off; cleared when the file hashes or its name goes; the same for a key file not delivered, which is read again when its back-off runs out although its size and time stay the same (design 11.3, 5.4) | F-188, F-018 | reported at first sight | report a not-delivered file from its first sight |
| `TestMisnamedRefusalByObjectID`: a misnamed truncated copy is refused, read again once its bytes change, and also at the next full listing when they change at the same size and time (design 11.3); the same for a misnamed key file | F-162, F-019 | refusal kept by name | remember a refused misnamed file by (name, size, modification time) |
| `TestReadErrorIsNotReady`: a `Get` that fails for a while (an online-only file) is not ready, never damage, for a segment and for a key file, and both are read once the error ends (design 5.4) | F-018, F-023 | classed malformed | class a `Get` error other than "not found" as malformed |
| `TestListingOneShardAtATime`: a full listing calls `List` once per shard, never for every shard at once; between full listings only changed shards are listed; every 10 minutes all; a file in a shard folder named `AB` is listed and read by content; a store without `ShardTimer` gets one `List(kind, "")` (LR-18, design 5.4) | F-017, F-019 | one `List(kind, "")` | make the full listing one `List(kind, "")` call |

### 6.5 Classifying, merging and publishing

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestWaitingForKey`: a segment and a pack under an unknown key wait, then merge and read after `Unlock` (design 11.3) | F-187, F-023 | classed not authentic | class a segment whose key id is not held as not authentic, which is not retried at unlock |
| `TestNewerFormatSegmentHeld`: a held segment under the current key is not merged and sets `NeedsNewer`; a later segment naming its versions sees them missing; a segment of another minor is a warn-only count and stops nothing (M2-D51) | F-036, F-116, F-028, F-030 | held records merged | merge the records of a segment `OpenSegmentChain` holds |
| `TestMergeStepsEndAtSegmentBoundaries`: a large arrival is published in steps, and every published snapshot holds each segment's versions all or none (LR-2) | F-116, F-199 | steps cut at 16 records | cut published steps at 16 records whatever the segment boundaries |
| `TestRefreshCrashOrder`: a state write failing at each point of section 3.5, through the `stateDir` wrapper (section 2.5), publishes nothing new, and a reopen gives the tree listing of a fresh merge; a crash between a `keyfiles` copy and its `anchors` entry, and one between the seen shards and `seen/tags`, are repaired at Open (section 3.5) | F-211 | publish before saving | publish the snapshot before saving the seen shards |
| `TestPlantedFilesBounded`: past test-lowered caps, planted segments that wait for an unknown key or are not authentic, and planted key files, are counted, not kept; they are read again at the next full listing and after `Unlock`; real segments still merge (S4-11, section 5.7) | F-023 | a row per planted file | keep a `segClass` row for every delivered segment that cannot merge |

### 6.6 Sentinel, withholding, presence and orphans

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestSentinelMissingSeenSegment`: a merged segment's file removed gives report-only at once, with its tag and sequence number; a renamed copy keeps it present; a second copy keeps it present after the first goes; report-only ends when it returns; a refresh that finds a seen segment missing and also merges an arrival of several steps publishes no snapshot with `ReportOnly()` false (section 3.2 step 3) (slice 5 adds F-222). Scenario: SC-28 (partial), if question Q8 agrees | F-019, F-021 | keyed by name | key the seen set by the name read instead of the object id (design 11.2's SC-09 break) |
| `TestSentinelGraceForUndeliveredSeenSegment`: a merged segment truncated at its name: not report-only at 23 hours, report-only at 24, ending when it is whole again (M2R-19; the owner's question 5; slice 5 adds F-222). Scenario: SC-17 (partial), if question Q8 agrees | F-018, F-188 | missing at once | treat a seen segment that is present but not delivered as missing |
| `TestSentinelOtherVault`: a `keys/` holding only another vault's key files gives the other-vault fact and report-only (M2R-26); that `PlanAcceptFolder` then refuses is `TestAcceptNeedsFreshUnlock`'s, in sub-step 11 | F-171 | judged from authenticated files | judge "another vault" only from authenticated key files |
| `TestWithholdingWarnOnly`: merged seen lists name B's 13 while B's 1 to 12 are delivered: warned after 24 hours, never report-only; B's 13 held under F-036, or waiting under a retired key, counts as delivered (design 11.6) | F-233 (only if question Q6 removes its line), F-108 | withheld means report-only | make a withheld tag turn the device report-only |
| `TestMissingPackReportedAfter24h`: a dropped pack and a truncated one that no device reads are reported after 24 hours with the versions they hold; one that returns clears; a pack that `Read` finds missing, of a version that is not a kept head, gets a first-seen time too (design 11.6, 5.7) | F-023, F-188 | checked only on read | check packs only when `Read` finds one missing |
| `TestOrphanReleasedAfterHourAndFullListing`: a root is released only after an hour and a full listing after that, and then shows under `Recovered`; a listing during which a folder is stood in for is not a full listing (design 5.3.1; section 3.2 step 0; F-207 waits for doctor's test, section 1.3) | F-210, F-023 (weak, question Q7) | released at one hour | release a root after an hour without waiting for a full listing |
| `TestTimersKeepSentinelClocks`: the not-delivered list filled, to a test-lowered budget, with junk at well-formed names, then a seen segment truncated and junk put at the newest key file's name: report-only at 24 hours, and the older vault after 24 hours (S4-10, section 5.7) | F-188, F-018 | the oldest times kept, whatever they are for | keep the oldest 65,536 not-delivered times whatever they are for |

### 6.7 History file, cache and rebuilds

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestTreeStoreOverLog`: merges spilled to a `treeStore` give the tree listing an in-memory store gives; a damaged frame gives `tree.ErrStore` | F-211 | frame ends returned | in `treeStore.Append`, return each block's end instead of its frame start |
| `TestOpenLoadsCacheAndCatchesUp`: an Open with the cache decrypts only the segments merged since it, and its tree listing equals a rebuild's | F-211 | rebuild every time | ignore the cache at Open |
| `TestStoreCutBackAtOpen`: blocks appended after the last cache write are cut at Open, and the tree is unchanged (L-6); a history file that cannot be opened, as when another process holds it on Windows, is retried and then rebuilt into a new generation, through the `stateDir` wrapper on every system and also with a handle held without write sharing on Windows (layout 4) [judgement: the Windows case] | F-211 | no cut | open the history file without cutting it back to `StoreLen` |
| `TestRebuildWithSeenSegmentGone`: a rebuild with a seen segment missing leaves it unmerged and out of the key, and merges it when it returns; a rebuild after `ErrStore` waits while it is missing (LR-10); a failed history read from a query asks the next refresh for a rebuild (section 3.3) | F-211, F-023 | skipped and keyed | let the `Builder` skip an unreadable seen segment and list it in the key |
| `TestRebuildUnpublishes`: during an in-session rebuild, `Snapshot` reports rebuilding and report-only, and `Entry` waits (LR-13); a snapshot taken before the rebuild still reads its history until `Close` (section 2.4) | F-211 | old snapshot stays published | rebuild while the old snapshot stays published |
| `TestCacheWritePolicy`: the cache is written after 2,000 segments or a spill and not within an hour, at `Close` after 200 or a spill, and after a rebuild or a change to the key's inputs (L-11, LR-10) | F-211 | written after every refresh | write the cache after every refresh |
| `TestCloseBetweenStepsKeepsEveryVersion`: `Close` between two published steps, with the cache written at `Close` (a test-lowered count), then Open: every version is present (LR-2). It comes here, after the cache, since with no cache Open rebuilds from every seen segment and the test could not fail | F-116, F-211 | the key lists every seen segment | list every seen segment in the cache key, not only those held in full |

### 6.8 Reading

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestReadInPackOneHeaderOneFrame`: a read inside the third chunk makes one 42-byte header read and one frame read (design 11.6) | F-094 | whole pack read | read the whole pack for each chunk |
| `TestReadUncheckedPackNotDelivered`: a changed frame byte gives not delivered for an unchecked pack and a refused chunk once the pack hashes to its name; a zero-filled pack still arriving is not delivered (the slice 1 note beside 5.7) | F-163, F-095 | classed malformed | class a frame failure from an unchecked pack as malformed (design 11.2's SC-06 break) |
| `TestReadInlineElsewhere`: a location-0x03 chunk in a held segment and in a missing one waits; a refused-by-decoder one refuses the chunk. The filter-refused case is slice 6's (F-235) | F-176 | held refused | refuse a 0x03 chunk whose segment is held instead of waiting |
| `TestReadMovedFileWhosePutIsNotAHead` (design 11.6, L-8; F-202's line stays, section 1.3) | F-126 | heads only | take `Entry`'s chunk list only from heads in memory |
| `TestContentFromHistoryFile`: `Content` of a non-head gives its put's chunk list from the history file, also after the put's segment left the folder (L-8) | F-126 | read from the segment | make `Content` read the put's segment in the vault folder |
| `TestMatchContentAtVersionLengths`: a file cut with other chunk sizes matches at the version's own lengths; a changed byte or a trailing byte does not (M2-D29) | F-045, F-158 | default chunking | split the reader with `DefaultChunkParams` instead of the version's plain lengths |

### 6.9 Accepting the folder

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestPlantedKeyFileSetAside`: a planted key file with a higher `fileGen` and key generation shows Locked, merged segments still read, no number is recorded; `AcceptFolder` sets it aside and the next Refresh shows no Locked; a real key file planted the same way leaves the list once `Unlock` authenticates it; a key file of another build, of any vault id, is set aside too (F-165); the entry of a planted file that has left the folder is dropped at the next acceptance (S4-12) (design 7.7, "SC-35"; slice 5 adds F-082, slice 6 F-224 and F-225). Scenario: SC-35 (partial) | F-081 | the guard not yet written | make the Locked check ignore the set-aside list |
| `TestAcceptWritesBackCurrentKeyFile`: after `keys/` is rolled back past a key replacement, accepting writes the current key's file back at its name, and a second device opens with the recovery key; after `keys/` is emptied, a restarted device opens as an older vault (section 3.1 step 5) and accepting writes the file back (slice 5 adds "nothing sealed under a key no key file holds"; slice 6 adds F-226) | F-154, F-156 | step 2 missing | skip step 2 of `AcceptFolder` |
| `TestAcceptWritesBackBesideJunk`: junk at the newest key file's name for over 24 hours; accepting writes `-restored-1` and ends the older vault here and on another device (M2R-6) | F-019, F-015 | stop at `ErrNameTaken` | stop at `ErrNameTaken` instead of trying the restored names |
| `TestAcceptWithDamagedState`: one damaged copy is repaired with no stop; two stop the vault; `Open`, two refreshes and an `Unlock` with both `anchors` copies damaged leave those copies byte for byte as they were, save no durable file and merge nothing new, and the stop and the M2R-5 refusal still hold afterwards (S4-7); a damaged `own` shard found at Open stops the vault; accepting rebuilds `anchors` keeping a retirement `keyfiles` still shows, `keyfiles` with exactly the files `anchors` records, the seen set, and `own` as a fresh tag; with `anchors` damaged and `keyfiles` intact, an old password gives `ErrStaleKey` and nothing is written (design 11.6, M2R-5, M2R-25). The `refused` row is slice 6's | F-213, F-022 | the guard not yet written | rebuild `anchors` from the folder's key files only, ignoring the `keyfiles` copies |
| `TestAcceptResultNamesOwnVersions`: another device's version whose segment vanished before a rebuild forced by a changed Unicode-tables key (the test-only variable of section 2.1) is listed, from its facts file; a crash after the seen reset still gives the list through `PendingAccepted`; a crash partway through the seen reset and a second acceptance list both rounds, once each; with `accepted` damaged, the plan says its unconfirmed entries are lost; `AckAccepted` removes entries; own versions from a planted own record come first (M2R-9; question Q9). Slice 5 adds the case after a real commit | F-129 (weak, question Q7) | taken from the tree | take the dropped versions from the tree instead of the facts files |
| `TestAcceptNeedsFreshUnlock`: a keychain key gives `ErrFreshUnlock`; a folder changed since the plan gives `ErrPlanChanged`; another vault gives `ErrOtherVault`, from `PlanAcceptFolder` too (M2R-26); a correct password typed while its key file is still arriving gives `wire.Waiting`; nothing is written in each case | F-171, F-213 | the guard not yet written | accept a keychain key in `AcceptFolder` |

### 6.10 The whole engine

| Test | Rules | Red first | Break it by |
|---|---|---|---|
| `TestReadingWritesNothing`: through a recording store, `Open`, two refreshes, `Unlock`, `Read`, `Content`, `MatchContent`, `Status` and `PlanAcceptFolder` call `PutNew` never (design 5.3) | F-022 | the guard not yet written | make `Refresh` write back a missing key file of the current key, as `AcceptFolder` does |
| `TestStateHoldsNoSecret`: after a scenario with two keys, a password change and a recovery key, no state file holds any key's or password's bytes (design 6.4, 11.6) | F-213 (weak, question Q7) | the guard not yet written | store each history entry's key in its `anchors` entry |
| `TestStatusFacts`: a table over the facts of section 2.2 slice 4 sets, `Overflow`, `KeyFileCopiesMissing` and `LastStateWriteFailure` included, each at 23 and 24 hours where a grace applies; no fact holds a file name | F-028, F-030, F-188 | the guard not yet written | count a file refused by F-030 as a write stop |

### 6.11 The benchmark

`BenchmarkMemoryAt200k` in `internal/engine` (design 9.5; L-14; LR-14 to LR-16, LR-18, LR-21, LR-23, LR-24). Benchmarks cite no rule [repo: `TestRuleCoverage` checks Test and Fuzz functions]. A seeded generator, consistent in its figures (LR-24), writes 200,000 files and a year of segments as vault files through a test-only writer that skips flushes (design 9.2). It opens with the cache, fills the inline-table cache to 8 MiB, and after `runtime.GC` and `debug.FreeOSMemory` reports live heap (`/gc/heap/live:bytes`) and the memory the system shows (`/memory/classes/total:bytes` less `/memory/classes/heap/released:bytes`) (LR-21; the owner's question 6). It fails (`b.Fatal`) above the limit of question Q3. It also reports the seen set's bytes per segment, confirming LR-16's 88 + 8; the peak of a full listing done one shard at a time (LR-18); a rebuild during a session after unpublishing (LR-13); the buffers of one largest segment read, up to 32 MiB (layout 5); and the curve at 100,000, 200,000 and 360,000 segments (LR-14). A `keys/` flood case fills Rules C and D with the current key's files and adds 10,000 junk files to `keys/`, and reports the key-file pass's peak and the `anchors` held (section 5.5) [judgement: the numbers]. Transients are sampled while alive, through the tree's test hook (LR-15) and an engine hook inside the listing. CI runs it nightly from slice 8 (design 9.6, M2R-40); slice 4 runs it once and records the numbers in its pull request [judgement].

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. Read "confirming decision D2's 40 + 8" for "confirming LR-16's 88 + 8": D2, of 2026-12-10, keeps the seen row's two hashes in the `seen/xx` files (the note beside Q4 under "Decisions by the main session"), and slice 2's memory benchmark counts the seen set at 48 bytes per segment since commit `7ad5d84`, as arithmetic until this benchmark measures it.)*

## 7. Order of work

Each sub-step ends with `make test`, `make vet`, `make fmt-check` and the must-run check green, and `go test -race ./internal/engine ./internal/state` where the gate or a goroutine is touched. A test is written, run red, then made green, within its sub-step.

1. **Decisions and preconditions.** The main session answers section 8's questions; slice 2 is merged with slice 3 (section 1.6), with the queries of section 2.6, or this sub-step adds them with tree tests; the store's batch listing if question Q21 agrees. `format.Cutoff.BodyHash` and `TestCutoffBodyHash`.
2. **Skeleton and history file.** `Options`, `Limits`, `Clock`, errors, `StopReason`, `WriteStop`, the `Status` types and `Status()` itself, empty at first, each later sub-step adding the facts its tests read, so those tests first fail for want of behaviour and not to compile (design 11.2); the `stateDir` interface; `fixture_test.go`; `treeStore` and `TestTreeStoreOverLog`. Edges `engine -> tree`, `-> state`, `-> wire`, `-> seal`.
3. **Create.** `NewVault`, `VaultDraft`, `Create`. `TestCreateNeedsReadBack`, `TestCreateRefusesNonEmptyKeys`. Edge `engine -> store`. Remove F-084's line.
4. **Open, without segments.** Steps 1 to 6 and 10 to 11 of section 3.1, the stored-copy unlock of step 5 reached with no `keys/` and with only files not delivered, with a key-file pass that authenticates, records entries and copies, and keeps key files' first-seen times in `timers`. `TestOpenWaitsForKeyFiles`, `TestOpenRefusesLayout` (its in-session half comes in sub-step 7), `TestOpenRefusesOtherBuildVault`, `TestOpenRefusesOlderKey`, `TestOpenCurrentKeyFileGone`, `TestOpenChoosesVaultWhenJoining`. Remove F-164's, F-171's and F-213's lines (F-171 here, since `TestOpenChoosesVaultWhenJoining` cites it).
   *(Note beside the original, 2026-12-12, by an agent for the main Claude session: sub-step 4 is built, with its six tests. It also adds `TestOpenKeepsDamagedAndNewerState` (F-213, a weak citation as decision Q7 allows, its doc comment saying why), which checks S4-7 at Open ahead of `TestAcceptWithDamagedState`; the guard was built first, so its red was shown by neutralising the guard. Open records the first-seen times of key files not delivered as soon as state is open, whatever the unlock then gives, as 3.1 step 2 says, and `Create` now opens its session with the key it drew (design 5.1). Three tests of section 6.3 will not be red first as their column says, since what F-213's and Open's tests needed is built: `TestSupersessionIsPermanent` ("supersession from files present only": the pass starts from `anchors.Superseded`, as F-213 says), `TestOlderVaultUndeliveredKeyFile` ("present for ever": a recorded key file listed but not delivered counts as present for 24 hours from its first sight, then as missing, which `TestOpenCurrentKeyFileGone` checks) and the first clause of `TestKeyRingHistoryCandidates` ("one candidate kept": every distinct history key is kept and tried, with no cap yet); each can be shown red under its Break-it-by line. Left for sub-step 5: `KeyForKeychain`, Locked by a new key (F-082, F-224), the key-file half of minWriter, retirements, the rounds of S4-8 (supersession now counts every edge from a key not recorded as superseded, so two keys whose files list each other both become superseded), Rules A to E, and a seam through which a test puts `faultDir` in place of the state folder that Open opens.)*
5. **The key-file pass in full, and `Unlock`,** with `Refresh` step 1 and its retries, supersession in rounds (S4-8) and section 5's budget. Section 6.3's tests. Remove F-081's and F-221's lines; SC-04 built.
6. **Listing and identification** (section 3.2 steps 2 and 3). Section 6.4's tests, with their key-file cases. Remove F-188's and F-162's lines.
7. **Classifying, merging, publishing,** a rebuild at Open with no cache, facts files, the seen set, the caps of S4-11. Section 6.5's tests but `TestWaitingForKey`, and the rest of `TestOpenRefusesLayout`.
8. **Sentinel, withholding, presence, orphans, timers.** Section 6.6's tests. In `ci/rules-later.txt`, rewrite F-207's reason: the orphan clock is built, and the line stays only for `doctor`'s test (M4). F-233's line as question Q6 decides; SC-17 and SC-28 partial (question Q8).
9. **Cache and rebuilds** (section 3.4). Section 6.7's tests after `TestTreeStoreOverLog`, `TestCloseBetweenStepsKeepsEveryVersion` among them. Edge `engine -> names` (question Q11).
10. **Reading.** Section 6.8's tests, and `TestWaitingForKey`, which reads after the unlock. Remove F-187's line.
11. **Accepting the folder.** `PlanAcceptFolder`, `AcceptFolder`, `PendingAccepted`, `AckAccepted`. Section 6.9's tests, with `PlanAcceptFolder`'s refusal of another vault in `TestAcceptNeedsFreshUnlock`. SC-35 partial.
12. **The whole engine.** `Status` complete, section 6.10's tests, `BenchmarkMemoryAt200k` run once. The package comment; `docs/scenarios.md` (Tests and Break it by cells, statuses, and a dated note for SC-17's expected result, question Q8); the list of design notes of section 5.8 and section 8 handed to the main session. The full check of CONTRIBUTING.md, "Running the checks".

## 8. Open questions for the main session, and risks

### 8.1 Questions, each with a recommendation

- **Q1. The budget.** Adopt Rules A to E of section 5.4, as draft 2 corrects them, in place of "the newest 16 entries and the newest copy of a current key"? **Recommended: yes.** The starting proposal fails in the three ways section 5.3 shows, two of them beyond the known concern; Rule C bounds both files and costs only a stop that a holder of the current key can already cause (M2R-32), and that the owner's key replacement now always ends. Draft 2 changed three things, each a [judgement] number for the main session to confirm: a replacement is recorded whatever Rule C says (draft 1's id caps let 16 small files block every replacement for good, the review's BLOCKER); Rule C counts only the ids current keys' files list, with a reserve of 16,400 ids below state's cap of 65,536 for replacements (R7); and the byte budgets are 4 MiB and 2 MiB, sized against the memory budget, where draft 1 had 32 MiB and 8 MiB.
- **Q2. A new write stop and Status facts.** `StopKeyFilesOverBudget`, and the facts `SupersededKeyFiles`, `KeyFilesOverBudget`, `Overflow`, `KeyFileCopiesMissing`, `LastStateWriteFailure` (M2R-55), `Rebuilding` and `StaleStoreFiles`, with dated notes beside design 4.1, 4.2 and 5.8? **Recommended: yes.** Reusing `StopStateDamaged` would tell the person the wrong cause.
- **Q3. The memory limit with the inline-table cache full (LR-21, L-14).** **Recommended: 106 MiB of the memory the system shows** (total less released, after `FreeOSMemory`), with live heap reported beside it. The 98 MiB share already leaves out the 8 MiB the cache may hold, so a run with the cache full fails at 98 + 8; the owner chose the memory the system shows (question 6), which already includes Go's own memory, so no further margin is subtracted, as LR-21 asks of a live-heap measure. M3's 44 MiB then stays data alone.
- **Q4. Cut 2 of layout 8: plan or fallback (LR-14)?** **Recommended: a prepared fallback.** Slice 4 keeps the 88-byte row (LR-16) with its two hashes behind one accessor, and applies the cut if `BenchmarkMemoryAt200k`, or slice 2's measured number, leaves less than about 10 MiB under Q3's limit [judgement]. The walk (slice 6) and the fork rule (slice 5) read those hashes, and the cut makes each read a shard file.
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. Not what was decided: the main session's decision D2 of 2026-12-10 makes cut 2 slice 4's plan, not a prepared fallback, so slice 4 keeps a 40-byte row and an 8-byte index in memory from the start, with the two hashes in the `seen/xx` files, whatever the measurement leaves (the note beside Q4 under "Decisions by the main session", and beside cut 2 in the layout's section 8).)*
- **Q5. The seen row's modification time.** LR-16's 88-byte row has no field for it, while the slice 3 note beside 6.2 keeps it on disk so the change signal survives a restart. **Recommended:** a 32-bit hash of the full 64-bit time in LR-16's 4 bytes of padding (S4-6), keeping 88 bytes; two different times then match with probability about 2^-32 whatever the file system's time resolution, which falls into design 5.6's stated residual [judgement]. Draft 1 said only "32 bits" of the time: the low 32 bits of nanoseconds since 1970 take only 2^23 values on a file system with whole seconds, since 10^9 = 2^9 × 1,953,125, so two times exactly 2^23 seconds (about 97 days) apart would match. The alternative is a 96-byte row, about 0.8 MiB per 100,000 segments.
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding docs-rules-ci-state/d2-corrections-not-beside-two-sentences (NOTE) of the review of the commits no reviewer had read. Under the main session's decision D2 of 2026-12-10 (the note beside Q4 under "Decisions by the main session") the row in memory is 40 bytes, this check in its 4 bytes of padding included, so read "keeping 40 bytes in memory" for "keeping 88 bytes" and "a 48-byte row" for "a 96-byte row": the alternative still adds 8 bytes a segment, about 0.8 MiB per 100,000 segments [arithmetic].)*
- **Q6. F-233's line.** Remove it in slice 4, as F-233's own line in `ci/rules-later.txt` and design 12 item 4 say, though F-233's held-by-the-hold and refused clauses (the slice 1 note beside 5.6, M2R-45) can only be tested in slice 6? **Recommended: remove it in slice 4,** and have slice 6's plan extend `TestWithholdingWarnOnly` with those two cases. Against it: the header comment of `ci/rules-later.txt` keeps the line of a rule that a later slice completes, and keeping it costs little, since `TestWithholdingWarnOnly` already cites F-108 (draft 1's "no honest rule to cite" was wrong). Keeping the line follows M2R-15's principle more strictly.
- **Q7. Weak citations.** Three slice-4 tests check behaviour whose only rule cannot be cited yet, or that no rule covers: `TestAcceptResultNamesOwnVersions` (F-226 until slice 6; cites F-129), `TestStateHoldsNoSecret` (design 6.4, no rule; cites F-213), and `TestOrphanReleasedAfterHourAndFullListing` (F-207 until `doctor`'s test, M4; cites F-210 and F-023). **Recommended:** accept those citations for slice 4; add F-226 to the first in slice 6 and F-207 to the third with `doctor`'s test; the second keeps its citation, unless the main session adds a rule on what local state may hold.
- **Q8. SC-17 and SC-28.** **Recommended:** slice 4's two sentinel tests cite them as partial, the change marks both rows partial, and a dated note in the catalogue's Notes records SC-17's 24-hour grace (the owner's question 5), since the M2R-19 note ties the 23- and 24-hour test to the change that marks SC-17 and the grace is slice 4's code. Slice 7 adds the simulator tests. The other choice leaves both rows to slice 7, which would then edit slice 4's tests to cite them.
- **Q9. AcceptResult's own versions.** Design 12 puts "AcceptResult's own versions" in slice 5, but `AcceptFolder` and its `accepted` list are slice 4's, and reading own lines and facts files needs no commit. **Recommended:** build the reading in slice 4, tested with a planted own record, and let slice 5 add the case after a real commit, with a note beside design 12.
- **Q10. Segments under a newly retired key (S4-2).** **Recommended:** in slice 4, a segment under a retired key not yet merged waits, and one merged before stays merged until slice 6 judges it again (F-219 is slice 6's). Taking merged ones out would make every key replacement drop all older data from the view in slice 4's tests, for a behaviour slice 6 replaces.
- **Q11. `CacheKey.Profile` and `Unicode`.** The tree leaves them to the engine [repo: `CacheKey`'s doc], so the engine needs `names.ProfileID` and `names.UnicodeTables()`, against design 2.1's "engine -> names is not needed". **Recommended:** add the edge `engine -> names` with a dated note beside 2.1, which that paragraph allows, rather than a tree helper in a slice still being built.
- **Q12. Tree queries.** **Recommended:** ask slice 2 to add `Objects`, `Using`, `LosingFolders` and the `Store.Scan` buffer contract (section 2.6) before it closes, so its layout review and tests cover them.
- **Q13. LR-13's "Read waits".** **Recommended:** read it as `Entry` waiting on the rebuilding snapshot. `Read` of an `Entry` taken earlier needs no snapshot and no history file, so it goes on (S4-5).
- **Q14. `SealedByThisDevice`.** **Recommended:** slice 5, with the seen row's own flag. No own segment exists before `Commit`, so a slice-4 version could only be tested on planted state.
- **Q15. `StopStateNewer`.** No rule covers local-state schemas, and every engine test must cite one. **Recommended:** slice 4 builds the stop and its Status fact, and slice 5's `TestCommitRefusesWhenStopped` tests it with the other stops.
- **Q16. F-236.** The owner agreed to skip `Icon` followed by a carriage return, `desktop.ini` and `Thumbs.db` (question 4). The engine reads through `store.List`, so **recommended:** a small change in `store.List` and `store.Inspect`, with F-236's rule text and its test, before or beside slice 4; slice 4's engine then needs nothing more. Also, housekeeping: dated notes in the specification recording the owner's answers beside F-222's bracket and the "waits for the owner's answer" sentences of its section 4 and 6, and in `ci/rules-later.txt`'s lines.
- **Q17. Damaged or newer state (S4-7).** A durable file whose load gave `ErrDamaged` or `ErrNewer` is never saved until accepting the folder rebuilds it, and while any is, no durable or facts file is saved and nothing new merges, with a note beside design 6.1, "Versions", and 6.3? **Recommended: yes.** Draft 1 saved `anchors`, `keyfiles` and the seen shards over damaged copies at the next Open, which ended the stop and M2R-5's refusal in silence. Merging in memory instead would publish views that state cannot remember (design 5.3 step 9).
- **Q18. Supersession in rounds (S4-8).** Compute supersession in rounds from the trusted keys, an edge into a trusted key never counting from a key that key's own files reach, with notes beside F-213 and design 7.2? **Recommended: yes.** F-213 leaves two key files that list each other undefined, and a naive pass leaves no current key for good.
- **Q19. Restored names.** Write a key file back under `-restored-<16 random hex characters>`, from `Options.Source`, instead of `-restored-<k>` for k from 1 to 16, still read by content? **Recommended: yes,** with notes beside F-226 and the M2R-6 note: the 16 names can be worked out and taken in advance by anyone who can write the folder (R6). Until the main session decides, slice 4 builds k from 1 to 16, as the specification says.
- **Q20. Set-aside entries of files that left (S4-12).** Drop, at each acceptance, the entries not flagged "absent when set aside" whose file has left the folder, with a note beside design 7.7 step 3? **Recommended: yes.** Otherwise rounds of planting and accepting fill the 16,384 entries with files already gone, and accepting refuses for good (R6). F-225 says nothing on entries of files that left; a file planted again then Locks again until the next acceptance.
- **Q21. A store listing in batches.** Add the optional batch listing of section 2.6 to `internal/store`, before or beside slice 4? **Recommended: yes.** Without it, a `keys/` planted with a million files is one listing of a million items at every refresh (R8), and the engine can only count that transient.
- **Q22. Creating into a half-delivered folder** (the review's NOTE adv/create-into-half-delivered-folder). `Create` checks only `keys/`, so a new device whose `log/` and `packs/` have arrived before `keys/` can write a second vault's first key file into the same folder, and so can two devices creating at the same moment. **Recommended:** decide it with M4's setup, which chooses between joining and creating: refuse also when `log/` or `packs/` holds a considered file, and list `keys/` again after the `PutNew` to report a second vault, which needs a note beside F-084. Slice 4 builds F-084 as written.
- **Q23. A pack under another name** (the review's NOTE fit/misnamed-packs-not-read-by-content). F-019 reads a misnamed file by content, but design 5.4.1 and 5.7 check and read packs by name only, so a pack under a conflict-copy name or in a wrong shard folder is reported missing after 24 hours. **Recommended:** record it as a residual against F-019, with a note beside design 5.7 [judgement]: a pack's name is its hash, so such a copy is rare, M3 heals the data, and reading packs by content would hash every misnamed pack at each full listing.

### 8.2 Risks

- **Size.** Slice 4 is the largest slice: 63 tests (57 in draft 1) and the benchmark. Its review may be long. If the main session prefers, it splits along section 7: sub-steps 1 to 5 and 11 (create, open, keys, accept), then 6 to 10 and 12 (listing, merge, sentinel, cache, read), each its own pull request, against design 12's "one pull request per slice" [judgement].
- **A moving tree API.** Slice 2's `merge.go` and `overlay.go` were uncommitted when draft 1 was written; they are committed now, and slice 2's branch was still gaining commits while draft 2 was written (`bc7b29d`) [repo, 2026-12-10]; section 2 depends on them.
- **Memory.** Under the owner's measure, the margin is about 12 to 15 MiB for Go's own memory and garbage (the note beside 13.2, question 6), so one of layout 8's cuts may come in slice 4 (Q4).
- **Fail-closed stops.** Rule C adds one more way a holder of the current key can stop writes; section 5.6 R1 argues it adds no new power, and the owner's replacement now always ends it. S4-7 stops merging while a durable state file is damaged, until the person accepts the folder.
- **Temporary behaviour.** Segments under retired keys wait in slice 4 (S4-2), so tests written now see behaviour slice 6 changes; no slice-4 test asserts that waiting beyond a Status count.
- **Placeholders.** The sentinel's grace protects OneDrive and iCloud placeholders only if they list as regular files, which rests on the specification's open decision 24 (M2R-27; design 13.1 item 14).
- **Windows.** History files held open, `RemoveLogs` of a generation another process holds, and the cut at Open run on Windows only in CI (layout 4); nothing in this plan was run there.
- **Citations.** A test may cite a rule it barely checks to satisfy `TestRuleCoverage`; section 6 names each citation, and Q7 the weak ones.

## 9. Sources and limits

- **Read in full for draft 1 (2026-12-09, by its writer):** `docs/design-m2-tree-and-commit.md`, every section and note; `docs/design-m2-tree-layout.md`; `docs/review-m2-design.md`; `docs/review-m2-slices.md`; `ci/rules-later.txt`, `ci/must-run.txt`, `ci/fuzz-targets.txt`; `CONTRIBUTING.md`; the specification's sections 1 to 7 and 9 to 12; `go doc -all` of `internal/state`, `internal/store` and the slice 2 tree package, as it stood in its worktree on 2026-12-09.
- **Read in part for draft 1:** the specification's change log, by search; `docs/scenarios.md` (header, notes, rows SC-01 to SC-17, SC-26, SC-28, SC-35, SC-41, SC-43 and SC-44); `docs/design-alpha-architecture.md`, by search, for an older vault, report-only and accepting the folder; `internal/state/codec.go` (caps) and `kinds.go` (the anchors and keyfiles encoders); `internal/format/keyfile.go` and `keyfile_open.go` (the `Cutoff` body, `Supersedes`, `KeyForkWinner`); `go doc` of the `format` types and functions named here; `internal/store/folder.go` (`path`); `internal/store/layout_test.go` (`caseSensitive`); `internal/archtest/rules_test.go` and `edges.txt`; the slice 2 worktree's `store.go`, `overlay.go` (`rebuildBloom`), `merge.go` (`findAffected`) and `memstore_test.go`; the vectors' `inputs.txt` for key generations.
- **Not reached by draft 1:** the slice 2 tree code beyond its exported API and the parts named; `docs/review-alpha-architecture-predesign.md`; the alpha design beyond the searches named; `internal/sim`.
- **Read for draft 2 (2026-12-10):** the review's findings and the skeptic's verdicts, handed over as structured text and not in the repository; the M2 design's 1.4, 5.2 to 5.8, 6.1 to 6.4, 7.1, 7.2, 7.6, 7.7 and 12 with their notes; the layout's sections 4 and 7 and its decisions L-1 to L-14; the specification's F-017 to F-019, F-021, F-023, F-027, F-062, F-064 to F-068, F-081, F-082, F-085, F-086, F-162, F-165, F-167, F-168, F-188, F-212 to F-214 and F-221 to F-226, F-233, and the `cutoff` table's retired count; conditions M2R-48 and M2R-55 of `docs/review-m2-design.md`; `ci/rules-later.txt`; in `internal/state`, `writeTwo`, `saveDurable`, `LoadAnchors`, `SaveAnchors`, `SaveKeyFiles`, `OpenLog`, the handling of a newer cache, the caps comment of `codec.go`, the classes in `doc.go` and the `Timers` type; in `internal/store`, the `Store` and `ShardTimer` interfaces, `Folder.ShardTimes` and `validPart`; in `internal/format`, `kfEncodedSize` and the size constants, and the signatures of `TestOnlyEncodeKeyFileWithMinWriter`, `UnlockWithRecoveryKey` and `Supersedes`; the back-off in `internal/platform/rename.go`; the function list of `internal/archtest/rules_test.go` and `edges.txt`'s engine lines; and, on slice 2's branch at `a737a6a`, `ci/rules-later.txt`, the specification's opening paragraph and draft 6 change-log entry, F-202, F-207 and F-210, and which of its tests cite F-126 and F-209 to F-211; at `bc7b29d`, its `ci/rules-later.txt` again and the list of files its last two commits change.
- **Not checked:** nothing in this plan was built or run. Every size in section 5.5 is arithmetic from the state encoder as written at `c03e52c` and from `kfEncodedSize`; the counterexamples of section 5.3 and the review's failure sequences are reasoned from the texts, not run; every [judgement] number (the budgets and the reserve, the 8 candidates, the 256 MiB cache bound, the 65,536 rows and timers, the 2^18 tags, the batch size) is unmeasured. Draft 2 did not read the tree API again, and whether the rounds of S4-8 settle every arrangement of edges was reasoned on the cases in section 4.3, not proved. Whether the tree keeps a scanned block, and the API of `merge.go`, can change before slice 2 is merged.
- **Counters.** Register: a plan, with decisions proposed for the main session, revised after a review. Borrowed lines: quotations of the designs and specification are verbatim; the starting budget proposal is the main session's, as given to the writer of draft 1; the findings, their fixes and the verdicts are the review's, and their wording is paraphrased here. Drift: section 5 replaces part of that proposal (Rules B to E), and draft 2 changes Rule C and the byte budgets; S4-1 to S4-12 and the new names of section 2.2 are this plan's choices. Touched: this file only. Persona: none.

## Review record

**Date worked on:** 2026-12-10, from the session environment. **Register:** a review record: findings by reading, the agents', and the changes they made to this plan. **Reviewed:** this file, draft 1, untracked on branch `m2-tree-commit` above commit `c03e52c`; before this revision its SHA-256 was `adf763ee5c886ca33648bccd8fd37f9a2e58bc15f7c8bb9f4551e34ead1aa1db`. Nothing was run: no code of slice 4 exists.

**Process.**

1. Two review lenses filed findings against draft 1: fitness (does the plan do what its sources ask of slice 4, in an order that builds) and adversarial (can a holder of a key, or anyone who can write the vault folder, break what the plan builds).
2. A skeptic tried to refute every finding and set the severity of each one it confirmed.
3. An agent, the reviser, applied the result for the main Claude session. This is a plan, not a design, so it changed the text directly, with no dated notes, and the table below records every change. It applied every confirmed BLOCKER, MAJOR and MINOR finding. It lists every NOTE-level finding below, and applied those whose fix corrects a fact or adds a small duty the sources already give slice 4; two that need a decision outside slice 4 became questions instead.

The findings and verdicts were handed over as structured text; none of them is in the repository.

**Counts.** Severities are the skeptic's unless marked "filed".

- Filed: 46 findings (BLOCKER 2, MAJOR 9, MINOR 23, NOTE 12): fitness 25, adversarial 21.
- Confirmed: 46 (BLOCKER 1, MAJOR 6, MINOR 23, NOTE 16). Four pairs are one defect seen by both lenses (damaged durable files saved over; Open's early waiting exit; the `accepted` list replaced; two wrong step numbers), so 42 distinct defects.
- Refuted (refused) in full: none. In part: 2, below. The skeptic lowered one finding from BLOCKER to MAJOR, four from MAJOR to MINOR and four from MINOR to NOTE, and raised none.
- Applied: all 30 confirmed BLOCKER, MAJOR and MINOR findings. Of the 16 NOTE findings, 13 were applied in the text, 2 became questions (Q22, Q23), and 1 corrected the argument of an open question (Q6).
- New in draft 2: choices S4-7 to S4-12; questions Q17 to Q23; six tests (`TestLockedByUnreadableNewerKeyFile`, `TestKeyFileMinWriterStopsWrites`, `TestSupersessionCycle`, `TestReplacementRecordedPastIDBudget`, `TestPlantedFilesBounded`, `TestTimersKeepSentinelClocks`), 63 in all; one test moved (`TestCloseBetweenStepsKeepsEveryVersion`, to sub-step 9).

| Finding | Severity | What changed |
|---|---|---|
| adv/id-caps-block-key-replacement: 16 small key files of the current key fill Rule C's id caps, after which no key replacement can be recorded and the stolen key stays current | BLOCKER | 5.4 Rule C rewritten (S4-9): a replacement is recorded whatever the budgets say, checked only against state's caps; ids count only while the key whose files list them is current; a reserve of 16,400 ids below state's cap is kept for replacements; replacements are found and recorded first in each pass. 4.3 defines a replacement. R1, R2 and the new R7 restate the residuals; 5.8, Q1. New test `TestReplacementRecordedPastIDBudget` |
| fit/damaged-durable-file-saved-over: Open and Refresh save `anchors`, `keyfiles` and seen shards over two damaged copies, resetting them in silence | MAJOR (filed BLOCKER) | New rule S4-7 in 2.5: a durable file whose load gave `ErrDamaged` or `ErrNewer` is never saved until `AcceptFolder` rebuilds it; while any is, no durable or facts file is saved, nothing new merges, and `Unlock` saves nothing; `ErrNewer` from the cache and the history file handled (2.5, 3.4). Applied in 1.1, 1.5, 3.1 steps 4, 6 and 9, 3.2 step 1, 3.3, 3.5, 4.7; Q17. `TestAcceptWithDamagedState` checks the copies byte for byte after Open, two refreshes and an `Unlock`, and the M2R-5 refusal afterwards |
| adv/damaged-durable-file-overwritten: the same defect | MAJOR | The same change; the test case asked for (damage both `anchors` copies, refresh, reopen, stop still there) is in `TestAcceptWithDamagedState` |
| fit/key-files-not-retried: key files not delivered or not ready are never retried, and refused misnamed key files are in effect remembered by name | MAJOR | 3.2 step 1 applies step 3's back-off, not-ready rule and full-listing re-reads to key files; 3.1 step 2 and 4.1 likewise; 1.1 and 1.3. Key-file cases in `TestNotDeliveredReportedAfter24h`, `TestMisnamedRefusalByObjectID` and `TestReadErrorIsNotReady`, before F-188's and F-162's lines go |
| fit/open-waiting-exit-before-stored-copies: Open's `Waiting` exit at step 2 pre-empts the stored-copy unlock and M2R-33 | MAJOR | 3.1 step 2 no longer ends Open; step 5's stored copies are tried with no delivered key file present; step 11 waits only when no key file is delivered and state records none. Two cases added to `TestOpenCurrentKeyFileGone`; sub-step 4 |
| adv/open-waits-forever-without-delivered-key-file: the same defect, with junk at the only key file's name or an emptied `keys/` | MAJOR | The same change. `TestOpenWaitsForKeyFiles` now covers joining only; a device with state opens and turns older after 24 hours (`TestOpenCurrentKeyFileGone`) and can accept the folder with a write-back (`TestAcceptWritesBackCurrentKeyFile`) |
| adv/timers-budget-drops-sentinel-clocks: junk fills the not-delivered list, so a later truncated seen segment or newest key file never gets a clock | MAJOR | 5.7 `timers` rewritten (S4-10): protected clocks, the not-delivered times of seen segments and recorded key files, never give way to unknown names and are kept up to state's cap, one that cannot be kept counting as past its grace; unknown names share the 65,536 per kind, the newest dropped first. 2.3, 3.2 steps 3 and 8, 4.6. New test `TestTimersKeepSentinelClocks` |
| fit/sentinel-after-published-steps: snapshots published during a refresh still say `ReportOnly()` false after it found a seen segment missing | MINOR (filed MAJOR) | 3.2: the sentinel's verdict is decided right after step 3 and carried by every snapshot published at step 7, at a spill and at step 9; step 8 runs the rest after the merge; 3.3. Case added to `TestSentinelMissingSeenSegment` |
| fit/tree-rule-lines-still-listed: slice 2 keeps the lines of F-200, F-202, F-203 and F-207, which slice 4's tests cite | MINOR (filed MAJOR) | 1.3 gains a paragraph on slice 2's four remaining lines (its branch at `a737a6a`, where F-209's and F-211's lines had already gone, so the F-211 tests keep that citation); 1.6 rewritten (slice 2 merged with slice 3, the branches parting at `43615f1`, specification draft 6); `TestOrphanReleasedAfterHourAndFullListing` cites F-210 and F-023 (Q7), the two reading tests F-126; sub-step 8 rewrites F-207's reason; section 6's citation rule |
| fit/f171-line-removed-a-step-late: a sub-step-4 test cites F-171, whose line left only in sub-step 5 | MINOR | F-171's line leaves in sub-step 4; 1.3's row names `TestOpenChoosesVaultWhenJoining` |
| fit/tests-before-status-and-plan: tests read `Status` and call `PlanAcceptFolder` sub-steps before they exist | MINOR | Sub-step 2 builds `Status()` empty, each sub-step adding the facts its tests read; `TestSentinelOtherVault`'s `PlanAcceptFolder` clause moved to `TestAcceptNeedsFreshUnlock` (sub-step 11) |
| fit/close-between-steps-cannot-fail-before-cache: the test passes at once in sub-step 7, before the cache exists | MINOR | `TestCloseBetweenStepsKeepsEveryVersion` moved to 6.7 and sub-step 9, with the cache written at `Close` at a test-lowered count |
| fit/minwriter-key-file-half-untested: F-189's key-file half has no slice-4 test | MINOR | New test `TestKeyFileMinWriterStopsWrites`, citing F-167 and F-171; the fixture list names `format.TestOnlyEncodeKeyFileWithMinWriter`; 1.2, 1.3 |
| fit/f082-filegen-criterion-untested: no test isolates F-082's `fileGen` criterion | MINOR | New test `TestLockedByUnreadableNewerKeyFile` (`fileGen` above the mark, key generation equal), slice 5 adding Commit and the F-082 citation; 1.2, 1.3 |
| fit/own-state-not-loaded-at-open: a damaged `own` never stops the vault in slice 4 | MINOR | 3.1 step 4 loads `own/chain` and the own shard of the latest line; `PlanAcceptFolder` and `AcceptFolder` load every own file the manifest names (2.5, 4.8); a case in `TestAcceptWithDamagedState` |
| fit/accepted-list-replaced: an acceptance replaces the pending `accepted` list, and a damaged `accepted` has no rebuild row | MINOR | 4.8 step 5 adds to the pending entries, one per version id and per segment, within 5.7's budget; step 7 gains an `accepted` row; `AcceptPlan.Damaged` includes it (2.2, 4.8); both cases in `TestAcceptResultNamesOwnVersions` |
| adv/accepted-list-overwritten: the same defect, after a crash partway through the seen reset | MINOR (filed MAJOR) | The same change; 3.5's `AcceptFolder` row and 5.7 say the entries are added to those pending |
| fit/shard-names-source: the plan does not say where shard names come from, so a shard folder named `AB` is never listed | MINOR | 3.2 step 2 takes the names from `ShardTimes` at each listing, and a store without `ShardTimer` gets one `List(kind, "")` with its transient counted; `TestListingOneShardAtATime` gains both cases |
| fit/old-generation-closed-early: one history file kept, so an in-session rebuild would close the log held snapshots read | MINOR | 2.3 `cacheState` and 2.4 keep every generation opened in the session open until `Close`, removed only by the next Open; 3.4; a case in `TestRebuildUnpublishes` |
| fit/windows-history-open-retry: the layout's Windows retry when opening the history file is missing | MINOR | 3.4: `OpenLog` retried 10 times, 25 ms doubling to 400 ms, through `Options.Clock`, then a rebuild into a new generation; 2.5; a case in `TestStoreCutBackAtOpen` |
| adv/key-pass-memory-unbounded: a holder of the current key can push every Open past 150 MiB through `keyPass`, `anchors` and `keyfiles` | MINOR (filed MAJOR; first sequence refuted) | 2.3 `keyPass` keeps only the facts decisions read and drops each opened key file, Rule A files only their object id; Rule C's bytes 32 to 4 MiB and Rule D's 8 to 2 MiB, sized against memory (5.4, 5.5 "Memory"); `keyfiles` loaded only when a copy is needed (2.5, 4.4); a `keys/` flood case in the benchmark (6.11); Q1 |
| adv/way-out-blockable-by-folder-writer: set-aside entries of files that left pile up, and the 16 restored names can be taken in advance | MINOR | Entries of files that left are dropped at each acceptance (S4-12; 4.5, 4.8 step 3, Rule E; Q20); the predictable restored names are stated in 4.8 step 2 and R6, and unpredictable names proposed as Q19, since F-226 and M2R-6 fix k at 1 to 16; a case in `TestPlantedKeyFileSetAside` |
| adv/other-build-files-never-set-aside: a key file of another build Locks whatever its vault, but only the vault's files are set aside | MINOR | 4.5 and 4.8 step 3 set aside every file refused by F-027, by SHA-256, whatever its vault, as F-165 says; a case in `TestPlantedKeyFileSetAside`; 5.8 |
| adv/accept-rebuild-budget: the rebuild of `keyfiles` ignores section 5, and the `anchors` rebuild order lets a flood crowd out the device's own copies | MINOR (first sequence refuted) | 4.8 step 1 records, in a rebuild, the password-opened files, then the `keyfiles` copies, then the other files present; step 7 rebuilds `keyfiles` with exactly the files `anchors` records; `TestAcceptWithDamagedState` checks it |
| adv/paired-saves-unordered: no order within the pairs `anchors` and `keyfiles`, seen shards and `seen/tags` | MINOR | 3.5: `keyfiles` before `anchors` when recording, `anchors` before `keyfiles` when trimming, the seen shards before `seen/tags`; repairs at Open (3.1 step 6) with the new fact `KeyFileCopiesMissing`; 2.5, 3.3, 4.7; both crashes in `TestRefreshCrashOrder` |
| adv/candidate-cap-and-recording-order: eight wrong history keys recorded first push out the true one; "the file the unlocker opened" is undefined for keychain and recovery keys | MINOR | 4.2: a new candidate is tried on a key file or a held segment of its id before the cap applies, and one that opens is proven and kept; candidates from password-opened files rank first; Rule C's order defined for keychain and recovery-key unlocks; R2 states that devices can diverge past Rule C; cases in `TestKeyRingHistoryCandidates` |
| adv/supersession-fixed-point-undefined: two key files that list each other leave supersession undefined, and a naive pass leaves no current key | MINOR | 4.3 rewritten (S4-8): edges, trusted keys and rounds, an edge into a trusted key never counting from a key that key's files reach; unrecorded files supersede nothing; Q18. New test `TestSupersessionCycle` |
| adv/arriving-key-file-called-wrong-password: Open and AcceptFolder call a correct new password wrong while its key file is still arriving | MINOR | 3.1 step 5 and 4.8 step 1 give `wire.Waiting` while a newer correctly named key file is listed but not delivered, within 24 hours of first sight; cases in `TestOpenWaitsForKeyFiles` and `TestAcceptNeedsFreshUnlock` |
| adv/seen-tags-budget-missing: `seen/tags` has no budget, so `ErrOverCap` can stop merging for good | MINOR | 5.7 gives `seen/tags` a budget of 2^18 tags, the most recently merged kept and the rest counted; 2.5's "never happens" corrected; R9 states the seen set's own growth |
| adv/planted-files-held-in-memory: files planted with no key are held one row each in `segClass` and `keyPass` | MINOR | S4-11: both tables capped at 65,536 rows (2.3, 5.7), files past the caps counted and read again at each full listing and when the keys change (R8); `segClass` remembers a correctly named unusable file by name, size and time; a store listing in batches proposed (2.6, Q21). New test `TestPlantedFilesBounded` |

**Refuted.** No finding was refuted in full. The skeptic refuted part of two:

- adv/key-pass-memory-unbounded: its first sequence, a holder of a retired key whose 50 key files of 4 MiB would stay open in `keyPass`. The skeptic: it "rests on a reading the plan does not force", since draft 1's 2.3 listed "superseded" as a class of its own and kept a `format.OpenedKeyFile` only "for an authenticated file", and Rule A kept only object ids. The second sequence, a holder of the current key filling Rules C and D while every key-file pass loads `anchors` and `keyfiles` whole, stands, and draft 2 changed the budgets for it.
- adv/accept-rebuild-budget: its first sequence, a rebuild of `keyfiles` copying 20 files of 4 MiB of a superseded key past the 64 MiB cap. The skeptic: "Rule A gives superseded files no copy, and plan 4.4 says section 5 decides which files are recorded, so a careful rebuild of keyfiles copies no flood of a superseded key." The second sequence, a flood at `fileGen` 0 crowding out the device's own copies in an `anchors` rebuild, stands.

The skeptic also lowered findings whose claim held only in part. fit/damaged-durable-file-saved-over went from BLOCKER to MAJOR: it needs both copies damaged, its security harm also needs a rollback and an old password, and its `ErrNewer` half can only leave an error unhandled, never cause a reset, since state never writes over a newer file. Four went to NOTE as no defect of the plan: fit/misnamed-packs-not-read-by-content (the plan follows design 5.4.1 and 5.7, so the gap with F-019 is the design's); fit/f233-line-before-hold-half (a weak argument on an open question, whose recommendation follows F-233's own line and design 12 item 4); adv/m2r5-open-undefined (the plan already pointed to the key-based reading); adv/create-into-half-delivered-folder (the plan builds F-084 and M2-D38 exactly, and the choice belongs to M4's setup).

**NOTE-level findings.**

- fit/query-store-error-rebuild: applied. A failed `treeStore` read sets an atomic flag that the next refresh reads and answers with a rebuild (2.4, 3.2 step 9, 3.3, 3.4); a case in `TestRebuildWithSeenSegmentGone`.
- fit/review-only-conditions-and-seams: applied. M2R-48's nodes in `AcceptPlan` (2.2, 4.8), M2R-55's `LastStateWriteFailure` (2.2, 2.5), and design 1.4's M8 seam (1.1, 3.2 step 8).
- fit/sc35-expected-result: applied in 1.4: slice 4 leaves SC-35's expected result as it is, and slice 6 extends it.
- fit/losing-folders-acknowledge: applied as a deferral: 2.2 says acknowledging `LosingFolders` is slice 6's `Acknowledge`.
- fit/step-cross-references and adv/cross-reference-slips: applied (3.1 steps 2 and 3, now pointing at steps 11 and 6).
- fit/retired-wait-first-seen: applied: the first-seen time of a segment waiting under a retired key is kept in `timers.WaitingForKey` under that key's id (3.2 step 4, 4.9).
- fit/read-missing-pack-first-seen: applied in 3.2 step 8; a case in `TestMissingPackReportedAfter24h`.
- fit/test-fault-seams: applied: the `stateDir` interface (2.5) and a test-only variable for the Unicode string of the cache key (2.1).
- adv/m2r5-open-undefined (filed MINOR): applied as a clarification in 3.1 step 5 and 4.8 step 1: "opens" means authenticates under any key the unlocker yields.
- adv/refresh-step0-keys-undefined: applied in 3.2 step 0; a case in `TestOrphanReleasedAfterHourAndFullListing`.
- adv/cutoff-block-size: applied in 5.5: 83 + 16r + 60n bytes per block, at least 99; the conclusion holds.
- adv/seen-row-mtime-bits: applied in 2.3 and Q5: a 32-bit hash of the full 64-bit time.
- fit/f233-line-before-hold-half (filed MINOR): Q6's argument corrected (draft 1's "no honest rule to cite" was wrong) and the counter-argument stated; the recommendation kept. `TestWithholdingWarnOnly` cites F-233 only if Q6 removes its line.
- fit/misnamed-packs-not-read-by-content (filed MINOR): behaviour unchanged; Q23 asks to record it as a residual against F-019.
- adv/create-into-half-delivered-folder (filed MINOR): behaviour unchanged; Q22 hands it to M4's setup.

**Open for the main session.** Section 8.1 gives the reasons; here each question with its recommendation.

- Q1, the budget: adopt Rules A to E as draft 2 corrects them (a replacement always recorded, ids counted only while their key is current with a reserve of 16,400, bytes 4 MiB and 2 MiB). Recommended: yes, the numbers being [judgement] to confirm.
- Q2, the new stop `StopKeyFilesOverBudget` and the facts `SupersededKeyFiles`, `KeyFilesOverBudget`, `Overflow`, `KeyFileCopiesMissing`, `LastStateWriteFailure`, `Rebuilding`, `StaleStoreFiles`. Recommended: yes.
- Q3, the memory limit with the inline-table cache full. Recommended: 106 MiB of the memory the system shows.
- Q4, cut 2 of layout 8. Recommended: a prepared fallback, applied only under about 10 MiB of margin.
- Q5, the seen row's modification time. Recommended: a 32-bit hash of the full time in LR-16's padding.
- Q6, F-233's line. Recommended: remove it in slice 4; keeping it until slice 6 is the stricter choice and costs little.
- Q7, three weak citations (F-129, F-213, and F-210 with F-023). Recommended: accept them for slice 4.
- Q8, SC-17 and SC-28. Recommended: partial in slice 4, with a dated note for SC-17's 24-hour grace.
- Q9, `AcceptResult`'s own versions. Recommended: read them in slice 4; slice 5 adds the case after a real commit.
- Q10, segments under a newly retired key. Recommended: not yet merged ones wait; merged ones stay until slice 6.
- Q11, the edge `engine -> names`. Recommended: yes, with a dated note beside design 2.1.
- Q12, the tree queries `Objects`, `Using`, `LosingFolders` and the `Store.Scan` contract. Recommended: ask slice 2 for them before it closes.
- Q13, LR-13's "Read waits". Recommended: `Entry` waits; `Read` of an `Entry` taken earlier goes on.
- Q14, `SealedByThisDevice`. Recommended: slice 5.
- Q15, `StopStateNewer`'s test. Recommended: slice 5's `TestCommitRefusesWhenStopped`.
- Q16, F-236 and the housekeeping notes for the owner's answers. Recommended: build F-236 in `store.List` and `store.Inspect` before or beside slice 4.
- Q17, damaged or newer state (S4-7). Recommended: yes.
- Q18, supersession in rounds (S4-8). Recommended: yes, with notes beside F-213 and design 7.2.
- Q19, unpredictable restored names. Recommended: yes, with notes beside F-226 and M2R-6; until then slice 4 builds k from 1 to 16.
- Q20, dropping set-aside entries of files that left (S4-12). Recommended: yes, with a note beside design 7.7 step 3.
- Q21, a store listing in batches. Recommended: yes, before or beside slice 4.
- Q22, creating into a half-delivered folder. Recommended: decide it with M4's setup; slice 4 builds F-084 as written.
- Q23, a pack under another name. Recommended: a residual against F-019, with a note beside design 5.7.

**What was not checked.**

- Nothing was run. Every failure sequence was reasoned from the texts by the lens that filed it and checked on the texts by the skeptic; none was reproduced.
- The reviser did not re-derive the findings or the verdicts, and no second skeptic read draft 2, so whether each change is enough is not checked. Three of the changes go past the fixes as filed, each marked [judgement] where it stands: Rule C's reserve of 16,400 ids, which closes the residual that repeated floods leave under the BLOCKER's fix; the reachability test of S4-8, since a test of direct back-edges alone fails on a ring of three keys; and the `keys/` row cap and the store's batch listing of S4-11 and Q21.
- That the rounds of S4-8 settle every arrangement of edges was reasoned on the cases in section 4.3, not proved.
- The reviser read what section 9 lists under "Read for draft 2", and did not read the tree API again.
- Every [judgement] number, the memory figures above all; Windows.

## Decisions by the main session

**Date:** 2026-12-10. **Register:** decisions, by the main Claude session, on the open questions of the review record above; none is the owner's (the owner answered the M2 design's six questions on 2026-12-09, "yes to all six", design 13.2). Each answer below is the question's recommendation, except where it says otherwise.

- **Q1** Yes: Rules A to E as draft 2 gives them, with their numbers [judgement]; slice 4 measures the memory they cost.
- **Q2** Yes: `StopKeyFilesOverBudget` and the Status facts listed, with dated notes beside design 4.1, 4.2 and 5.8 written in the change that adds them.
- **Q3** Yes: 106 MiB of the memory the operating system shows, with the inline-table cache full, live heap reported beside it (owner question 6).
- **Q4** Yes: cut 2 is a prepared fallback, used only if the measurement leaves under about 10 MiB of margin.
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: changed by the main session's decision D2 of 2026-12-10, which answers layout condition LR-14's question: cut 2 is the plan for slice 4, not a fallback. In memory each seen row keeps the object id (the SHA-256's first 16 bytes, F-012) and the rest of the 88-byte row of the LR-16 note beside layout 2.3, without the other 16 bytes of the SHA-256 and the 32-byte previous hash: a row of 40 bytes plus an 8-byte index, 48 bytes per segment [judgement] until slice 4 builds and measures it. Walks and the fork rule read the two hashes from the `seen/xx` files. The note beside layout section 8's cut 2 records the same decision.)*
- **Q5** Yes: a 32-bit hash of the full 64-bit modification time in the seen row's padding.
- **Q6** **No, the stricter choice:** F-233's line stays in `ci/rules-later.txt` until slice 6, which builds its hold and refused clauses (condition M2R-15: a rule's line stays until the slice that completes it). Slice 4's withholding test cites F-108 and the other rules it checks fully.
- **Q7** Yes, with each weak citation's doc comment saying why it is the closest rule.
- **Q8** Yes.
- **Q9** Yes.
- **Q10** Yes.
- **Q11** Yes.
- **Q12** Yes: before slice 4's code, a short change to slice 2's tree adds `Objects`, `Using` and `LosingFolders` and states the `Store.Scan` block lifetime, with tests red first.
- **Q13** Yes.
- **Q14** Yes.
- **Q15** Yes.
- **Q16** Yes: F-236 is built in `store.List` and `store.Inspect` after slice 2 is merged and before slice 4's code, with dated notes in the specification and `ci/rules-later.txt` recording the owner's answers.
- **Q17** Yes.
- **Q18** Yes, with the notes beside F-213 and design 7.2.
- **Q19** **Yes, now:** slice 4 builds the unpredictable names (`-restored-` followed by 16 random hexadecimal characters drawn from `Options.Source`), not k = 1 to 16, with the notes beside F-226 and M2R-6 in the same change.
- **Q20** Yes, with the note beside design 7.7 step 3.
- **Q21** Yes.
- **Q22** Yes: decided with M4's setup; slice 4 builds F-084 as written.
- **Q23** Yes: a residual against F-019, with a note beside design 5.7.
