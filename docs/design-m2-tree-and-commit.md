# Design: M2, tree and commit

This is the milestone design of M2, "Tree and commit" (design section 12). It says how CloudCrypt turns the records in a vault folder into one tree of files and folders, how a device writes its own changes as new files in that folder, what a device keeps on its own disk so it notices a folder that was rolled back or tampered with, and how M2 tests all of this. M2's code is written from this document once its review has passed.

## 0. Status

- **Draft 2, 2026-12-09.** Drafted by agents for the main Claude session, from the sources in section 15, and revised the same day after a completeness check of draft 1 found 32 gaps; section 15 lists what draft 2 changed. The owner has not reviewed it.
  *(Note beside the original, 2026-12-09, by the main Claude session: the 10-lens delta check of draft 2 ran on 2026-12-09, with a re-check of the reader side of the 2026-12-08 correction notes that stands in for the owed re-check as M2-D53 says (27 items applied, 6 partial, 6 not reader-side). Verdict: GO_WITH_CONDITIONS. Its MAJOR and MINOR conditions, M2R-1 to M2R-45, are applied as dated notes beside the text they correct, as are five NOTE-level ones where a one-line note avoids a wrong reading; the other NOTE-level conditions are in the review only. Owner question 5 is new (13.2), and questions 2 and 3 gain consequences. Before slice 2's code, the memory layout of M2R-11 gets its own short review. Record: docs/review-m2-design.md.)*
- **What it covers.** Everything that the M2 row of design section 12 and its note R7-26 give to M2; section 1 maps each item to the section that designs it. In short: the merge in `internal/tree`; the engine's open, refresh, read and commit paths in `internal/engine`, with the store changes they need; the anchor half of device-local state in `internal/state`; the acceptance filter for segments under retired keys, the record of refused segments, the waiting runs and the merge hold; the simulator `internal/sim` with its five invariants; the start-up, segment-budget and memory measurements; and a recommendation for the specification's open decisions 26 and 27.
- **What comes next.** (1) The 10-lens delta check of this document (design section 12, M2 row; `CONTRIBUTING.md`, "Review gates"). (2) Code, in the slices of section 12, every test red first and then green. (3) M2's adversarial pass, aimed at data loss, before M2 exits.
- **Departures.** Where this document departs from the design's text or one of its dated notes, it says so in place and lists the choice in section 14, as M2-D1 and up. It proposes dated notes for the design and new rules for the specification, but writes neither: they are written after the delta check accepts them [judgement].
- **Citations.** "Design 7.1" is section 7.1 of `docs/design-alpha-architecture.md` as corrected by its dated notes, where a later note wins over an earlier one and over the text. "F-109" is a rule of `docs/format-spec.md`, draft 4. "Proposed F-205" is a rule this document proposes for that specification (section 11.1); the number is the one it gets if the rules are added in the order listed there. "SC-01" is a row of `docs/scenarios.md`. "Condition 13" is a condition of the pre-code review, `docs/review-alpha-architecture-predesign.md`; "R7-26" and "RC-4" are conditions of its addendum 4, part B. "M1 code" means the packages as they stand at the M1 exit, read with `go doc -all`.
- **Labels.** [judgement] marks an estimate or a choice made here. [recall] marks a fact from memory that nobody here checked. [measured] marks a number measured while drafting, with the machine named in section 9.

### Words this document uses

- To **seal** bytes is to encrypt and authenticate them under a key, so that any change is detected (design 6.2).
- A file's **object id** is the first 16 bytes of the SHA-256 of its exact bytes; packs and segments are named by it (F-012). A **chunk id** is an HMAC of a chunk's plaintext under the vault key that seals it, so equal chunks have equal ids only under one key (F-045).
- An item with the **must-understand** bit is one a reader that does not know it may not skip (F-035).
- A device's **device tag** is a random 16-byte id it writes inside each of its segments, with a sequence number and the previous segment's hash (F-102 to F-104).
- A key file's **`fileGen`** goes up by one with every new key file (F-054). A vault key's **key generation** goes up with every key replacement and is for display order (design 5.3).
- A key file is **superseded** when a newer key file lists its key in its `history` block, with a key that really opens it (F-167). A **`cutoff` block** is the part of a key file that lists the keys a key replacement retired and the runs of their segments it accepts (F-066).
- A key file is **set aside** when the person told the device to ignore it, through `doctor --accept-folder` (design 7.5).
- A **node** is one file or folder, named by a random 16-byte node id. The root folder's id is 16 zero bytes (F-125).
- A **version** is a `put`, `move` or `delete` record. Its **version id** is the SHA-256 of the record's exact bytes (F-129). Its **base** lists the version ids it replaces.
- A **head** is a version of a node that no other version of the same node names in its base (design 7.1). A **kept head** is a head that is not discarded; a `discard` record names a version the person resolved away (J5). A node's discards are **void** when applying them all would hide every live head; the node then shows all its heads (3.3 step 5).
- A **group** is a set of kept heads with equal content and placement, shown as one (design 7.1 calls this collapsing). When a file node has several groups, the **winner** keeps the plain name and each other group is a **conflict head**, which M3 shows as a conflict copy.
- A **segment** is one file in `log/`, holding one commit from one device (design 6.5). A **pack** is one file in `packs/`, holding encrypted chunks (design 6.4). An **inline chunk** is a chunk stored inside a segment (F-110).
- A segment is **admitted** when the acceptance filter lets it into the merge (F-185), and **merged** when its records are in the tree.
- **Waiting** means not merged or not readable yet, because something it needs has not arrived (F-023). **Not delivered** means a correctly named file whose bytes do not hash to its name yet (F-018).
- A **current key** is a vault key the device holds that no newer key file replaces; a **retired key** is one that key replacement retired (design 8.5; section 7.2). A segment under a retired key that the cutoff does not accept is **refused**, and a refused segment is **inert**: it changes nothing (F-185).
- A **run** is one entry of a key file's `cutoff` block: a device tag, a count, and the sequence number and SHA-256 of the run's newest segment (F-066).
- The **merge hold** is the pause on merging new segments under the current key while a newer key file is unread (design 8.5, correction). The key files that started it are its **triggers**.
- A **newer-format segment** is an admitted segment holding a must-understand item this build does not know. F-036 keeps it out whole and makes the vault read-only.
- The **seen set** is the set of segments this device has merged. With the vault id it is the **vault-folder sentinel**. **Report-only** is the state in which the device changes nothing in the vault folder or the mirror (design 6.6).
- The **anchors** are what a device records about the key files it has authenticated: the vault id and the highest `fileGen` and key generation (F-081, F-171).
- An **own segment** is one this device sealed, whatever tag it carries (R7-1).
- The **gate** is the per-vault lock that lets one refresh or commit run at a time (design 5.1). The **batching floor** is the rule that a device writes at most one segment every 5 seconds (design 6.4).
- A **snapshot** is an immutable view of the merged tree that readers share without copying (design 5.2).

## 1. Scope

### 1.1 The M2 row and the R7-26 note, item by item

| Item, as the design words it | Designed in |
|---|---|
| "`tree` merge with permutation property tests" | 3; tests 11.4, 11.5 |
| "`engine`" | 2, 4, 5 |
| "`store`" | 2.1 (changes), 5.4, 10 |
| "Commit/ErrStale" | 4.1, 4.2 |
| "segment batching" | 4.6 |
| "reader" | 5 |
| "the anchor half of `state` (anchors, seen-segment set, vault-folder sentinel, merged-tree cache; Conditions 1, 7, 13, 15)" | 6; anchors 7.1; seen set and sentinel 5.6; cache 6.2 and 9 |
| "inline small chunks, batching floor and caps" | 4.4 to 4.6 |
| "segment-budget and start-up measurements (Condition 13)" | 9 |
| "`internal/sim` and the five invariants" | 8 |
| R7-26: "the acceptance filter for segments under retired keys" | 7.3 |
| R7-26: "the refused-segment set and the facts rows 24 to 27 need about it (R7-22)" | 7.5, 6.2 |
| R7-26: "the waiting runs and their report" | 7.4 |
| R7-26: "the merge hold" | 7.6 |
| R7-26: "SC-35 also covers the hold ending at set-aside" | 7.6, 7.7; test 11.2 |
| R7-26: "M7 supplies the key-file side" | 7.8 |

### 1.2 Scenarios

M2 writes these rows' tests red first (design 12): SC-01, 02, 05, 06, 09, 15, 17, 23, 24, 27, 28, 35 and 44. The catalogue's note 1 also places SC-03, SC-07 and SC-08 in M2 [judgement there]; this document keeps them. M2 also finishes SC-04, whose last part "comes with M2's device state (F-081)", adds the engine half of SC-16, and adds three rows the design asks for in 11.3 (section 11.2). Section 11.2 gives each its test.

### 1.3 Rules from `ci/rules-later.txt`

Each line listed for M2 gets its test, and the change that adds the test removes the line (CONTRIBUTING.md):

| Rule | What M2 builds | Section |
|---|---|---|
| F-081 | marks recorded only from authenticated, not superseded key files | 7.1 |
| F-082 | Locked by an unreadable key file with a higher `fileGen` | 7.1, 7.7 |
| F-096 | verified reuse of a chunk already in a pack | 4.4 |
| F-109 | inline or pack for a commit's new chunks | 4.5 |
| F-114 | verified reuse of an inline chunk of another segment | 4.4 |
| F-162 | refusals of misnamed files remembered by object id only | 5.4 |
| F-165 | a key file of another build stops writing | 7.1, 7.7 |
| F-171 | the recorded vault id; foreign key files ignored | 7.1 |
| F-185 | the acceptance filter runs first; refused segments are inert | 7.3, 7.5 |
| F-187 | a pack or segment under an unknown key waits | 5.5, 5.7 |
| F-188 | not delivered: retried, reported after 24 hours | 5.4 |
| F-189 | the effective minWriter | 4.10, 7.1 |
| F-197 | the seen list holds the newest merged segment per tag | 4.7 |

M2 also takes two lines from M4. F-084: the engine's creation calls, which setup uses, refuse a `keys/` folder that already holds a file a reader would consider (M2-D38). F-164: `Open` refuses a whole vault when it can authenticate no key file and every key file it considers is of another format minor (5.2, M2-D66). At M2's exit no line names M2, and `ruleMilestone` in `internal/archtest/rules_test.go` becomes 2.

### 1.4 What is not M2, and the seams it leaves

- **M3, the mirror.** The poller, the plan matrix of design 7.2 with rows 24 to 27, the apply order, conflict-copy names fixed at first materialization, the one name sanitiser, `plainout`'s placement guard, healing a lost pack, SC-12 and SC-42. Seams M2 leaves: snapshot queries by node and by rendered path; heads with their slots; `Descends`; the group behind a base; `Read`; `Content` and `MatchContent`, which compare a mirror file with a version by chunk ids under that version's key (R7-8); the refused-version facts (R7-22); "sealed by this device" for row 17's adoption (R7-13); the versions that left the view when the person accepted the folder, own versions first, taken from the record of own segments (M2-D47, M2-D60); the missing-data facts the heal needs (5.7); and the orphan and collision facts. M3's design also owes two plan changes that M2's tree makes visible. First, on a node whose discards are void, rows 19 to 21 and `conflicts --keep` must commit a version that names every live head, not another discard (3.3 step 5, M2-D54). Second, the plan needs a row for a base that is now a losing head, as on the device whose own edit lost the plain name in SC-01: today that cell falls into row 13 for good (13.1, item 11).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. A conflict copy renders in the folder 3.3 step 8 gives its representative, which can be `Recovered` or an orphan root.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. When the person removed every copy of a node, the version that names every live head is a delete; Commit writes it from a batch of discards that names every kept head (4.2).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. The seam for the versions that left the view also includes `PendingAccepted` and `AckAccepted`, so the list survives a crash (7.7).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-20. M3 also owes the quiet-coalescing window of design 6.4, if 9.3 finds it needed, and SC-44's segment-budget half, checked through its planner (9.3).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-28. M3 relies on the engine ending a folder's losing heads with each new folder version (3.3 step 6).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-34. The seams add `Snapshot.RefusedOwn` (5.1).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-2 and L-12 and conditions LR-2, LR-13 and LR-22. Three seams change. The version queries (`Present`, `Version`, `Descends`, `History`, `Entry`, `Content` and `SealedByThisDevice`) take the node and can return an error (3.2, 5.1). M3 must not hold a snapshot across published steps: it takes the snapshot again whenever a newer one is published, or plans from one taken after the refresh, since a snapshot held through a large arrival keeps about 46 to 54 MiB of copied pages [judgement]; the engine publishes a large catch-up in steps that end at segment boundaries, so no published snapshot holds part of a segment (layout section 5 of `docs/design-m2-tree-layout.md`). And by LR-13, in the option its review recommends, a rebuild during a session first unpublishes, so M3 lets go of the snapshot it holds and waits.)*
- **M4, the agent and command line.** Status texts and notices, `status.json`, the keychain, the registry, the `doctor --accept-folder` command and its typed phrase, the per-operating-system state folder, setup's screens, F-190 and F-191's text. Seams: `NewVault` with its recovery-key read-back, `Vault.Status`, `Unlock`, `PlanAcceptFolder` and `AcceptFolder`, `Acknowledge`, `KeyForKeychain`, `ReadRefused` for writing a refused change out through `plainout`, and a read-only open of local state for `doctor`.
- **M7, key replacement.** `replace-key`, the pre-check, writing `cutoff` blocks (F-070, F-071), chaining a fork's losing key, SC-36, SC-37 and SC-43, the way out of a run gap (R7-3), the old high-`fileGen` gap (R7-6) and the planted `cutoff` block (7.1). M2 builds the reader side, which takes key files as they are (section 7.8).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-32. M7 also owes the third gap of 7.1: `replace-key` must be able to write while F-189 or F-036 stops other writes.)*
- **M8, garbage collection.** `intent` and checkpoint records, the sweeper, recording deliberate removals so the sentinel accepts them (design 6.6), and removing stale temporary files. Seam: the sentinel's missing-segment check is one function M8 extends.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. One more seam: M8's sweeper must keep its fence above the 1 hour in which a retry may reuse a failed attempt's packs (M2-D46).)*

## 2. Packages and import edges

### 2.1 Responsibilities and new edges

`internal/archtest/edges.txt` orders our packages from top to bottom: `cmd/cloudcrypt`, `cmd/cloudcrypt-ui`, `internal/agent`, `internal/mirror`, `internal/engine`, `internal/store`, `internal/tree`, `internal/format`, `internal/wire`, `internal/seal`, `internal/names`, `internal/plainout`, `internal/state`, `internal/platform`, `internal/platform/spawn`, `internal/sim`. A package may import only packages lower in the list, and `TestArchAllowedEdges` fails on an import that is not listed and on a listed edge nobody uses, so M2 adds exactly the edges its code uses.

| Package | Responsibility in M2 | New edges (all downward) |
|---|---|---|
| `internal/tree` | Pure merge: records in, an immutable snapshot out (section 3). No I/O and no clock. Encodes and decodes its own cache bytes. | `tree -> format`, `tree -> wire`, `tree -> names` |
| `internal/state` | Device-local files of one vault: schema, encoding, atomic writes (section 6; its API is in 6.1). It cannot import `format`, `wire`, `seal`, `names` or `tree`, which sit above it, so it stores plain byte arrays and an opaque cache blob. | `state -> platform` |
| `internal/engine` | The vault session: open, refresh, read, commit, the acceptance filter, the hold, the sentinel, status facts (sections 4, 5, 7). The only writer of the vault folder, through `store.PutNew`. | `engine -> store`, `engine -> tree`, `engine -> wire`, `engine -> seal`, `engine -> state` (it already has `engine -> format`) |
| `internal/store` | Decision 26's exact names and refusal of links (section 10); a modification time on each listed file; an optional probe of shard-folder times (5.4). | none |
| `internal/format` | Four additions, with the signatures below: the authenticated body fields of a newer-format segment (5.5.1); a pack or segment header read from its first 42 bytes (5.7); a footer-only pack check for dedup (4.4); and a test-only key-file writer with a chosen `minWriter` (4.10). | none |
| `internal/names` | One addition: `UnicodeTables`, which names the Unicode versions of the tables `CollisionKey` uses, for the cache's key (6.2). `names` already imports the `norm` package; no other package may (`edges.txt`). | none |
| `internal/platform` | A streaming form of the atomic writer for the large cache file (6.1). | none |
| `internal/sim` | The simulator, entirely in `_test.go` files (section 8). The non-test package stays `doc.go` only. | none: `TestArchAllowedEdges` checks the imports of non-test files only, and `TestArchSimOnlyInTests` only forbids non-test files elsewhere from importing `internal/sim` |

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-13. In the `internal/tree` row, read "no I/O of its own and no clock" for "No I/O and no clock". The tree now reads and appends its history, but only through a `Store` interface that the engine passes in, as `Encode` writes through an `io.Writer`: it reads in `Merge` and the version queries and appends in `Spill` and `Builder.Add`, so those calls return errors, and a snapshot's history reads fail once the vault is closed (sections 3.3 and 4 of `docs/design-m2-tree-layout.md`). `TestArchTreePure` in `internal/archtest` keeps `os`, `io/fs`, `path/filepath`, `syscall` and `time` out of the tree's non-test files. The engine implements the `Store` over a `state.Log`, an append-only file of opaque blocks in the state folder (layout 3.3; 6.1), and `internal/tree/doc.go` changes with slice 2.)*

`engine -> names` is not needed: `format.EncodeRecord` stores names in NFC (F-132), and collision keys are the tree's. Nor is `engine -> platform`: the engine takes its clock and device label as options, and only `internal/state` writes local files. If a slice's code turns out to need one of them, that change adds the edge to `edges.txt`, and its review checks that design 5.2's order allows it.

The additions below `engine`, so that slice 1 can be reviewed before code:

```go
package format

// OpenSegmentChain is OpenSegment, except that a segment whose only refusal
// is ErrMustUnderstand comes back with its body fields from the writer level
// to the seen list, no records, no inline table, and held true (5.5.1).
func OpenSegmentChain(file []byte, vaultKey *seal.Key) (seg *Segment, held bool, err error)

// ReadObjectHeader reads the common header of a pack or segment from its
// first 42 bytes, with the checks of F-161 step 3, without the rest.
func ReadObjectHeader(b []byte) (ObjectHeader, error)

// OpenPackFooter checks a whole pack outside its frames: layout, trailer and
// footer, which must authenticate (F-090 to F-092). It opens no frame. For
// verified dedup (F-096).
func OpenPackFooter(file []byte, vaultKey *seal.Key) (ObjectHeader, []PackEntry, error)

// TestOnlyEncodeKeyFileWithMinWriter is EncodeKeyFile with a chosen
// minWriter, for tests of F-189 (4.10). Test-only by name.
func TestOnlyEncodeKeyFileWithMinWriter(src *seal.Source, floor seal.Floor, spec *KeyFileSpec, minWriter uint16) ([]byte, error)

package names

// UnicodeTables names the Unicode versions of the norm package's tables and
// of the standard library's, which CollisionKey uses (6.2).
func UnicodeTables() string

package platform

// WriteFileAtomicFunc is WriteFileAtomic with the bytes written by write, so
// a large file is never held in memory twice (6.1).
func WriteFileAtomicFunc(path string, perm os.FileMode, write func(io.Writer) error) error
```

*(Note beside the original, 2026-12-09, by the main Claude session: slice 1. Read `ReadPackHeader(b []byte) (ObjectHeader, error)` and `ReadSegmentHeader(b []byte) (ObjectHeader, error)` for `ReadObjectHeader`: F-161 step 3 checks the magic against the type of the folder the file was found in (F-020), which a function given no type cannot do, so a segment's header in `packs/` would have passed it. Slice 1 also adds `format.KeyFilePath` and `format.ParseKeyFilePath` (M2R-51), which `doctor` now uses, and the optional `store.LayoutChecker` with `Folder.CheckLayout`, which names, for each of the three folders `keys/`, `packs/` and `log/`, the entry standing in its place (the first one found, if there are several), a link, a case variant or an entry of the exact name that is not a folder, in an error wrapping `store.ErrLayout`; `PutNew` refuses with `ErrLayout` in the same cases (5.2 step 1).)*

### 2.2 The repository rules still hold

- No new package imports `net/http` (only `cmd/cloudcrypt-ui` may) or `os/exec` (only `internal/platform/spawn` may), and none uses cgo.
- `internal/sim` stays test-only: no non-test file outside it imports it.
- Only `internal/wire` and `internal/format` parse bytes from the vault folder. The engine hands every vault byte to `format`. `internal/state` parses its own local files, which are not vault bytes; its decoder follows the parser rule anyway (typed error, no panic, bounded allocation) and is fuzzed (11.5).
- Only `internal/engine` writes the vault folder, and only through `store.PutNew`.
- The new test-only key-file writer is named `TestOnly...`, declared in a non-test file of `internal/format` and used only in tests, as `seal.TestOnlySource` is; `TestArchTestOnlyIdentifiers` keeps it out of production code.
- No new module is needed, so `go.mod` and `docs/dependencies.md` do not change.

## 3. The merge (`internal/tree`)

### 3.1 What goes in and what comes out

The engine reads each segment with `format.OpenSegment`, which is all or nothing (F-116), and passes the records of admitted segments only (section 7.3). The tree never sees a refused, waiting, held or newer-format segment. It never keeps a `format.Record`, whose `Raw` and `Fields` alias the segment body (M1 code), so the engine copies each record into a `tree.Entry`.

Inputs of one merge step:

- the entries of newly merged segments;
- the segments whose records leave the set: a merged segment the acceptance filter now refuses ("The other order", design 8.5), or one the person's acceptance of the folder drops (7.7);
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. The segments that leave also include a merged segment that judging again finds waiting under a retired key (5.3 step 5).)*
- the refused-version map: for each version the device refused, its node id and base ids (R7-16, R7-22; kept in local state, 6.2);
- the release set: the orphan roots whose hold has ended (design 6.5; the engine keeps the clock, 5.3.1).

Output: a new immutable snapshot, and the nodes whose rendering changed.

### 3.2 The Go API

```go
package tree

// Entry is one record of a merged segment, copied out of format.Record.
type Entry struct {
	Version    format.VersionID
	Kind       format.RecordKind
	Node       format.NodeID
	Parent     format.NodeID
	Name       string // stored bytes, used as stored (F-133)
	NodeKind   format.NodeKind
	Size       uint64
	Modified   int64
	Executable bool
	Chunks     []format.ChunkRef
	Base       []format.VersionID
	Written    int64            // F-128
	Target     format.VersionID // discard only
	Level      uint16           // raise-min-writer only
	Home       Home
}

// Home says where a record was read, and the facts of its segment that are
// shown to a person. Label and Time may be false (design 8.5); they are for
// display only.
type Home struct {
	Segment wire.ObjectID
	Index   int      // the record's index in its segment
	KeyID   [16]byte // the segment's key id
	Tag     [16]byte // the segment's device tag
	Label   string   // device label as stored (F-107)
	Time    int64    // segment time (F-106)
}

// Refused is what the merge needs about one version the device refused.
type Refused struct {
	Node format.NodeID
	Base []format.VersionID
}

// Input is one merge step. Refused and Release are whole sets, not changes
// to them: Merge recomputes what differs from prev's.
type Input struct {
	Add     []Entry
	Remove  []wire.ObjectID
	Refused map[format.VersionID]Refused
	Release map[format.NodeID]bool
}

// Merge returns the snapshot of prev's record set with in applied, and the
// nodes whose rendering changed. prev may be nil, for a fresh merge. Merge
// never changes prev, which stays valid for whoever holds it. For any record
// set, the result equals the fresh merge of that set (3.5).
func Merge(prev *Snapshot, in Input) (*Snapshot, Changes)

// Snapshot queries. A Snapshot is immutable and safe for concurrent use.
func (s *Snapshot) Node(id format.NodeID) (NodeView, bool)
func (s *Snapshot) Stat(path string) (NodeView, bool)    // rendered names, "/" between them
func (s *Snapshot) List(folder format.NodeID) []NodeView // a rendered folder's children
func (s *Snapshot) ListRecovered() []NodeView            // the children of Recovered, which has no node id
func (s *Snapshot) Heads(id format.NodeID) []Head        // every head of the node, with its slot
func (s *Snapshot) Conflicts() []Conflict                // file nodes with conflict heads
func (s *Snapshot) Group(v format.VersionID) []format.VersionID // the members of v's group, or nil
func (s *Snapshot) Present(v format.VersionID) bool
func (s *Snapshot) Version(v format.VersionID) (VersionView, bool)
func (s *Snapshot) Descends(h, b format.VersionID) bool  // 3.4
func (s *Snapshot) HeadSetDigest(id format.NodeID) [32]byte // 3.4; for ErrStale
func (s *Snapshot) History(id format.NodeID) []VersionView  // every present version, oldest first
func (s *Snapshot) Orphans() []Orphan                    // orphan roots and their missing parent ids
func (s *Snapshot) Chunk(id format.ChunkID) (Location, bool) // where a head's chunk lives, for dedup
func (s *Snapshot) MaxRaiseLevel() uint16                // F-189
func (s *Snapshot) Collides(folder format.NodeID, name string) bool // for M3's conflict-copy names
func (s *Snapshot) Canonical() []byte                    // the tree listing of proposed F-211

// Encode writes the snapshot as merged-tree cache bytes under key; Decode
// reads them back, refusing with a typed error anything over max bytes or
// malformed, and never panics (design 11.2).
func (s *Snapshot) Encode(w io.Writer, key CacheKey) error
func Decode(r io.Reader, max int64) (*Snapshot, CacheKey, error)
```

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-2, L-5 and L-9 and condition LR-20. The API changes as the layout's 3.4 lists, with the signatures of its 3.3. `Merge` returns an error and takes a non-nil prev: in its comment, read "prev is never nil: `Empty(st)` is the snapshot of no records, and the fresh merge at the year scale is a `Builder`" for "prev may be nil, for a fresh merge". It reads prev's `Store` and never writes it; on an error, which wraps `ErrStore`, it returns only the error, and prev stays valid (L-5, L-9). `Present`, `Version`, `Descends` and `History` take the node and return an error, and `Heads` and `HeadSetDigest` return an error (L-2); `NodeView` of a Deleted node carries no heads, which `Heads` gives. `Decode` takes the `Store`, and `CacheKey` gains `StoreGen` and `StoreLen`. New: `Store`, `Ref`, `MaxBlock`, `ErrStore`, `StoreError`, `Empty`, `OverlayBytes`, `Spill` and `Builder`. By LR-20, `History` is paged, for example `History(n, before, limit)` with at most 1,024 versions a call, or returns an iterator; a `VersionView` carries a chunk list only when the caller asks; and at the year scale `Canonical()` stays test-only or writes to an `io.Writer`. The other queries are unchanged and never read the history file.)*

*(Note beside the original, 2026-12-11, by an agent for the main Claude session, after the review of M2's slice 2 (finding rules/f207-release-keyed-by-node, MINOR): read `Release map[Root]bool` for `Release map[format.NodeID]bool`, where a `Root` names one orphan root as the engine's clock records it (5.3.1): its node and the parent id that holds it back, an `Orphan`'s `Node` and `Missing` (`Orphan.Root()` gives it). Keyed by node, one release freed every orphan root of the node: its winner's, each conflict copy's, which condition M2R-2 makes a root of its own, and any root of the node seen later; so a root first seen a minute before showed under `Recovered` once another root of its node was due, short of F-207's hour, and taking the node out of the set sent a root already shown back to waiting. Now each root is released on its own. Two roots that one parent id holds back, such as a node's winner and a copy in one missing folder, are one root with one first-seen time, and a root stays released while new versions keep it waiting for the same parent. The Builder's `Finish(refused, release)` takes the same type, and the merged-tree cache keeps the set as pairs of ids (`CodeVersion` 7). `TestMergeReleasesEachRoot` checks a node whose copy and winner become orphan roots at different times, waiting for different parents.)*

`NodeView` gives a node's id, kind, state (3.3, step 7), rendered parent and name, stored parent and name, why it sits under `Recovered` if it does, its winner group and conflict groups, whether its discards are void (step 5), whether its content is waiting, and its losing folder placements. `Recovered` has no node id: every 16-byte value can be a real node's id, so a reserved one could be forged by any writer, and its children come from `ListRecovered` instead. `VersionView` gives a version's id, node, kind, written time, `Home`, counted bases, slot and content (size, executable bit, modified time, key id, the segment that holds its inline chunks, the `Home` of the record that holds its chunk list, which for a move is the `put` it inherits from (step 3), and its chunk list when loaded). A **slot** says what a version is now: winner, member of the winner group, conflict head, member of a conflict group, discarded, delete head, or not a head.

### 3.3 The algorithm

Each step below is defined on the set of entries, never on the order in which they arrived (3.5). Proposed rules F-199 to F-210 state the same steps for the specification (section 11.1).

**Step 1. Versions and duplicates (proposed F-199).** A `put`, `move` or `delete` entry is a version of its node. A `discard` is not a version; step 5 uses it. A `raise-min-writer` adds its level to `MaxRaiseLevel` and nothing else. An entry of any other kind is ignored: F-036 keeps must-understand kinds out of the merge, so only optional kinds such as a `checkpoint` reference (0x07) arrive here, and F-037 says to skip them. Entries with equal version ids are one version, since equal ids mean equal bytes (F-129). Its `Home` is the holding segment with the smallest object id [judgement], and the tree remembers every holding segment, so removing one segment keeps a version that another still holds.

**Step 2. Counted bases (proposed F-200).** For a version `v` of node `n`, each base id `b` is first replaced through the refused-version map: if `b` is a version the device refused and that is not present, it is replaced by that version's own base ids, and so on until no id is a refused, absent version (R7-16; a visited set stops any loop). The result may be several ids, the "nearest accepted ancestors" of R7-16 (M2-D29). Each resulting id `c` is a **counted base** of `v` only if `c` is a version of node `n`. An id that names no present version is kept as a pending name: if a version with that id arrives later as a version of `n`, it is not a head. An id that names another node's version is ignored, and `doctor` lists the record [judgement: in format 0 a base across nodes has no meaning].

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-4 and condition LR-6. Read "a version of `n` that the device refused" for "a version the device refused": only refused-version entries whose node is `n` replace a base, and a base that names another node's refused version is ignored like any other id of another node, as L-4 decides for moves (the note beside step 3). Otherwise `n`'s heads would depend on another node's refused version, and a removal, which derives again only the nodes that lost an entry, would leave `n` showing a conflict copy that a fresh merge does not show. The same holds in step 3's refused-base case and in `Descends` (3.4). Only junk records with bases across nodes, written by a key holder, reach this. F-200, which slice 1 added to the specification, changes with it in slice 2, as does the independent decoder's tree (`internal/specdecoder`), and `TestMergeRemovalEqualsFresh` gains the sequence (layout 3.1).)*

**Step 3. Moves (proposed F-202).** A `move` carries only a new parent and name, one base and a written time (M1 code, the field table). It takes its node kind, size, modified time, executable bit and chunk list from its base, followed through moves to a `put`. The **content home**, the segment whose inline table the `put`'s location-0x02 entries name (F-126), is that `put`'s segment. If the chain reaches a `delete` or a version of another node, the move is not a version; `doctor` lists it. If the chain reaches an id that is not present, the move is a version whose content is waiting. If the base is a refused version, step 2's replacement applies and the latest present resulting version gives the content [judgement: this shows the accepted content the reversal of design 8.5 restores].

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-4. For the two sentences that begin "If the chain reaches", read: "If the chain reaches a `delete`, the move is not a version; `doctor` lists it. If the chain reaches an id that is not a version of `n`, whether absent or another node's, the move is a version whose content is waiting." Telling an absent id from another node's version would need an index of every version, which the layout does not keep (L-2); nothing is lost, since a writer can already make such a move by naming an id that does not exist. `doctor` (M4) finds such records with its own pass. F-202, which slice 1 added to the specification, changes with it in slice 2, as does the independent decoder's tree (`internal/specdecoder`); `TestMergeMoveBaseOtherNode` tests it (layout 3.1 and 3.5).)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: open for slice 6, which builds refused versions. The last sentence of step 3, which F-202 states ("with the latest present resulting version (F-205) taken when there are several"), can let a clock decide data. When a step of a move's chain meets a refused version that has several bases, step 2's replacement gives several present versions, and their written times choose the one the chain follows; so the clock decides whether the chain reaches a `delete`, and with it whether the move is a version and which versions are kept, where design 7.1 lets a clock choose only a name (11.4, `TestMergeClockChangesOnlyNames`). Slice 2's property tests found it: with every written time redrawn, 19 of 3,000 random record sets kept other versions, and none did once the nodes whose move chain meets several versions in one step were left out [measured once by an agent of slice 2, with scratch tests kept outside the repository]. F-202 keeps its choice until slice 6 decides the rule: only a refused version with several bases reaches it, and no device refuses a version before slice 6. Scenario SC-47 stays partial, and its test leaves such nodes out of its comparison.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session, after the slice 2 review (finding rules/f202-step-candidates-text-vs-code): a second point is open for slice 6, beside the clock of the note above. When a step of a move's chain meets a refused version and step 2's replacement gives several ids, the text does not say which records are candidates for "the latest present resulting version": whether another node's version is one, and whether a move that is no version, because its own chain reaches a `delete`, is one. Both the reference merge (`internal/tree`) and the independent decoder's tree (`internal/specdecoder`) take only the `put`, `move` and `delete` records of the move's own node, a move that is no version included, and follow the latest of them; the oracle of the tree's property tests reads it the same way. So another node's version is passed over like an id that no record has, as the L-4 note above suggests [judgement], and a latest candidate that is no version makes the move no version too. Two record sets tell the readings apart; in each, the refused-version map holds one refused version R of node n. Set A, R's bases P and Q: n puts P, `p.txt` in the root, written at 10; node m puts Q, `q.txt` in the root, written at 20; n moves M to `moved.txt`, base R, written at 30. If every present version is a candidate, M's chain reaches Q, another node's version, so M's content waits and n's kind is not known; both trees take P and show n at `moved.txt` with P's content. Set B, R's bases P and M1: n puts P, written at 10; deletes it with D, base P, at 20; moves M1 to `m1.txt`, base D, at 30, which is no version; and moves M2 to `m2.txt`, base R, at 40. If only versions are candidates, and a move whose chain reaches a `delete` is not one (this step; F-199), M2 takes P's content and n shows at `m2.txt`; both trees follow M1 to D, so M2 is no version and n is deleted. With P as R's only base, both trees show n at `m2.txt` [measured by an agent on 2026-12-10, in both trees at commit 4a7235c, with scratch tests kept outside the repository]. Like the clock, this needs a refused version with several bases, which no device has before slice 6. Slice 6 decides both: when it writes F-202's sentence on several ids, the rule names its candidate set, and the review suggests adding sets A and B to `TestMergeMoves` and `TestTreeWinner`.)*

**Step 4. Heads (proposed F-201).** The heads of `n` are its versions that no counted base of another version of `n` names. Delete heads are heads; they are never shown.

**Step 5. Discards (proposed F-203).** A discard names a node and a target. It **applies** when the target is a version of that node. A target that is not present waits and applies once it arrives. A target that is a version of another node, or all zero bytes, is inert, and `doctor` lists it; the M1 review left exactly this question to M2. A discard of a delete head is inert [judgement]. The **kept heads** of `n` are its heads that are not deletes, minus the targets of its applied discards. One more rule: if the applied discards would leave `n` with no kept head while it has heads that are not deletes, none of `n`'s discards applies, and `n`'s discards are **void**. Two devices that resolved one conflict in opposite ways then both see both copies again, and nothing is dropped (design 7.1, "Nothing is dropped"; M2-D7).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-22. A discarded head stays a head for good, so a later void would bring back every copy ever discarded on that node, not only the current ones. Fix [judgement, the second of the skeptic's two options]: F-230 also adds to each new put's or delete's base the node's heads that an applied discard names in `planned` (4.2), so a settled conflict's loser stops being a head at the next edit. Effect, stated: a void still revives the heads discarded since the node's last put or delete.)*

A further discard cannot end a void state, because its target is already a target. The way out is a version whose base names every live head of `n`: a `put` of the content the person keeps, at the placement they keep. It ends every head, so `n` has one head again, whatever its discards say. So on a node whose discards are void, M3's rows 19 to 21 and `conflicts --keep` commit such a `put`, not a discard; `NodeView` says when that is the case (a seam, 1.4; M2-D54). A rule that let the newest discard win was not chosen: the discards' written times would then decide which versions are kept, and design 7.1 lets a clock choose only a name (`TestMergeClockChangesOnlyNames`, 11.4). A node with more than 256 live heads, the cap on base ids (the field table of specification section 7), needs two such commits [judgement].

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. When every copy of n is gone, the version that names every head is a delete, which Commit writes from the discards (4.2); a batch that discards only some kept heads is written as given. Residual: two devices that each delete a different copy without seeing each other still make the node void, so both copies come back; nothing is dropped (M2-D7).)*

**Step 6. Groups and the winner (proposed F-204, F-205).**

- Kept heads are grouped. Two file versions are in one group when their parent id, stored name bytes, size, executable bit and list of (chunk id, plain length) are equal. Two folder versions are in one group when their parent id and stored name bytes are equal. Modified time and chunk locations are not compared, so the same bytes saved at the same path on two devices show as one file (M2-D5). The same bytes saved under two different vault keys have different chunk ids (F-045), so they stay a conflict: a stated residual that loses nothing.
- Versions are ordered by written time as a signed integer, then by version id as an unsigned number. The larger is the **later**. J5 says "the later edit" keeps the plain name; on equal times the larger version id wins, as F-085 breaks key-fork ties by the larger hash (M2-D4).
- A group's **representative** is its latest member. The winner is the group with the latest representative. Each other group of a file node is a conflict head, rendered by M3 in the representative's own parent folder, from the representative's own stored name, its segment's device label and its written time (M2-D4).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. Read "rendered by M3 in the folder step 8 gives the representative" for "rendered by M3 in the representative's own parent folder".)*
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session, after the slice 2 review (finding rules/design-3.3-not-noted-for-draft6-amendments): F-205, as draft 6 of the specification amended it on 2026-12-10, also makes conflict heads of the other groups of a node whose winner's content is waiting. So read "Each other group of a file node, or of a node whose kind is not known because its winner's content is waiting (step 3), is a conflict head" for "Each other group of a file node is a conflict head". Such a node has no kind yet, so this sentence gave its other groups no part: the reference merge made them conflict heads, and the independent decoder's tree showed them nowhere. Both now make them conflict heads (`TestMergeWinner`; `TestTreeWinner`, whose node w keeps its put as a conflict head beside a winning move whose content waits). Otherwise whether a put shows at all would depend on whether it was written later than the move (11.4, SC-47).)*
- A folder node renders only its winner. A conflict copy of a folder cannot hold the children, which name the folder's node id and can be in one place only, so it would show an empty duplicate. The losing placements stay in the history and in `NodeView` (M2-D6).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-28. A folder's losing heads never end today: a later version that names only the winner leaves them live, so a folder deleted later can reappear at a losing placement (step 7). A new version of a folder ends its other live heads [judgement, the first of the skeptic's examples]: a put or delete names them in its base, and a move is written with one discard of each, as 4.2 does for groups (M2R-3); 1.4 tells M3.)*
- A version whose content is waiting (step 3) cannot be compared by content, so it is a group of its own until its content arrives [judgement].
- The node's kind is its winner's kind. If the winner's content is waiting, the node is shown with its content waiting, and `Read` answers "waiting". A conflict group whose content is waiting is kept the same way; it is never dropped [judgement].

**Step 7. Node states (proposed F-206).**

- **Live**: the node has a kept head.
- **Deleted**: it has heads and no kept head, so every head is a delete. A later `put` naming the delete brings it back.
- **Kept for children**: a deleted folder that is an ancestor of a live node. It is found without asking what is rendered, so the rule is not circular: walk up from each live node through the parent ids of placements (step 8); every deleted folder met is kept for children, and the walk goes on from that folder's own placement. A walk stops at the root, at a node it has already visited, and at a parent that step 8 does not take as a folder (a file node, live or deleted, or a node with no version or whose kind is not known yet). A folder kept for children is rendered at the placement of the latest present version, other than a delete, that its delete heads' counted bases name. If no such version is present, the folder is treated as an orphan root (step 8). This covers a folder deleted on one device while another device added a file inside it: the folder comes back holding the new file (M2-D8; owner question 2 in section 13).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. The walk starts from the placement of each live node's winner and of the representative of each of its conflict groups (step 6), and goes up through the parent ids of placements (step 8); read "an ancestor of a rendered placement" for "an ancestor of a live node". Otherwise a conflict copy whose folder a winning move left behind, and that was then deleted, renders in a folder no device shows.)*
- **Unknown**: the node has no version, only discards or base names that point at it. It is not rendered.
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session, after the slice 2 review (finding rules/design-3.3-not-noted-for-draft6-amendments): F-206, as draft 6 of the specification amended it on 2026-12-10, also makes a node unknown, and not rendered, when it has versions but no head. So read "the node has no version, only discards or base names that point at it, or it has versions but no head" for "the node has no version, only discards or base names that point at it". Each version of such a node is a counted base of another, which no writer can make, since a version id is the hash of bytes that name its bases (F-129). Its kind is not known, so a parent id that names it makes an orphan root (step 8, case 3), and the tree listing has no line for it (3.4). The reference merge already did this; the independent decoder's tree had refused such a record set, and now does it too (`TestMergeKeptForChildren`; `TestTreeStates`, node Y).)*

**Step 8. Placement (proposed F-207, F-208, F-210).** Each rendered node is placed from its winner's parent id and name, or for a folder kept for children from the version step 7 names.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. The representative of each conflict group is placed the same way from its own parent id, by cases 1 to 4: a parent that is the node itself or a file sends that copy to `Recovered`; a parent with no version or a kind not known yet makes that copy an orphan root, waiting and released like any other (5.3.1); a parent in a cycle carries the copy with it.)*

1. A parent id of 16 zero bytes places the node in the root.
2. A parent id equal to the node's own id (the decoder allows it), or one naming a file node, live or deleted, places the node under `Recovered` at once, and `doctor` lists the record [judgement: a file never holds children]. A node's kind is its winner's, or for a deleted node that of its latest present version other than a delete.
3. A parent id naming a node with no version, or a node whose kind is not known yet (its winner is a move whose content is waiting, step 3), makes the node an **orphan root**: it and everything under it are "waiting for data" until the release set names it, and then it is placed under `Recovered` (design 6.5; the engine's clock decides when, 5.3.1). When the parent's kind becomes known, a folder takes the node home and a file sends it to `Recovered` by case 2, with no record (M2-D69).
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session, after the slice 2 review (finding rules/f207-kind-not-known-parenthetical): F-207, as draft 6 of the specification words it from 2026-12-10, gives the parenthetical's case as one example of three. So read "(for example, its winner is a move whose content is waiting, step 3; it is unknown, having versions but no head, as the note of this date beside step 7 reads it; or it is deleted and has no present version other than a delete, or its latest such version is a move whose content is waiting)" for "(its winner is a move whose content is waiting, step 3)". The other two cases already followed from case 2's last sentence and from F-206 as amended, so nothing required changes [judgement]; both trees make an orphan root under all three [measured by an agent on 2026-12-10, at commit 4a7235c, with scratch tests kept outside the repository].)*
4. Otherwise the node has an edge to its parent folder.
5. **Cycles.** Each folder has exactly one parent edge, so a cycle is found by one walk over the folders, visiting each once. In each cycle, the edge given by the latest version (step 6's order) is not used, and that folder is placed under `Recovered` with its subtree, at once (design 6.5, "a cycle goes there at once"; M2-D3). This equals adding the edges in ascending order and skipping any edge that would close a cycle (3.5), which is design 7.1's "skipped in (time, version id) order". A later merge that removes the cycle brings the folder home with no record.
6. **`Recovered`** is a folder in the root that no record names. Placements under it are derived on every merge and never written back, so a late parent or a move that ends the cycle brings a node home with no record (design 6.5). If a real node in the root has the collision key of "Recovered", the synthetic folder is shown as "Recovered (CloudCrypt)", lengthened like a suffix (step 9) if that collides too (M2-D10).

**Step 9. Names in one folder (proposed F-209).** In each rendered folder, the root and `Recovered` included, children are grouped by `names.CollisionKey` of their stored names. In a group of two or more:

- Members are ordered by **placement-since**, then by node id. A version's placement-since is its written time, unless it has a counted base with the same parent and name, in which case it is the smallest placement-since of those bases [judgement]. A node's placement-since is that of the version that gives its placement: its winner, or for a folder kept for its children the version step 7 names. So the file that held a name first keeps it, and later edits or another file's rename never take it away (M2-D9). Design 6.5 says "the earlier version keeps the name"; this reads "earlier" as earlier at that name.
  *(Note beside the original, 2026-12-11, by an agent for the main Claude session, after the review of M2's slice 2 (finding rules/f209-psince-loop-decoder-overflow, MINOR): F-209, as draft 6 of the specification amended it on 2026-12-11, gives a loop of such bases a placement-since, which this bullet left without a value: two or more versions each of which reaches every other through counted bases with their parent and name share one, the smallest placement-since of such a base of theirs outside the loop, or, with none, the smallest written time among them [judgement]. So read, after "[judgement]": "Versions whose such bases form a loop share one placement-since, the smallest of such a base's outside the loop, or, with none, their smallest written time." No writer can make a loop, since a version id is the hash of bytes that name its bases (F-129). The reference merge had cut a loop where its walk met it, so which name took a suffix depended on the loop's version ids, and the independent decoder's tree recursed without end; both now follow F-209 (`TestPlacementSinceOfALoop`, `TestTreeLoopPlacementSince`).)*
- The first member keeps its stored name. Each other member is shown with " (" + the first 8 hex characters of its node id + ")" inserted before its last extension. The extension is the last "." and what follows, unless that "." is the name's first or last character [judgement]. If the result still collides with another name shown in the folder, 16 and then 32 hex characters are used.
- Names are used as stored (F-133): no NFC again, no Windows forms, no sanitiser. Those are M3's, at materialization (design 6.5, 7.6). M3 checks its conflict-copy names against the folder with `Collides`.

**Step 10. What a snapshot holds.**

- For each node: its state, kind, stored and rendered placement, its groups with their members, its delete heads and discarded heads, its versions with counted bases, and placement-since.
- For each version: id, node, kind, written time, `Home`, counted bases, slot, a content digest (SHA-256 over its list of chunk id and plain length) for file versions, and the `Home` of the `put` whose chunk list it uses (itself for a `put`; for a `move`, the `put` step 3 reaches). Chunk lists are kept only for heads, a `move` head keeping the list it inherits (3.7, M2-D50); the engine reads others from that `put`'s segment when asked (`Vault.Content`, 5.1).
- For the whole snapshot: per-folder indexes by rendered name and by collision key, the conflict list, the orphan roots with their missing parent ids, the highest `raise-min-writer` level, a chunk index over the heads' chunks for dedup, and the canonical listing.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. The snapshot does not hold the canonical listing; `Canonical()` builds it on demand (3.4). Version rows of non-heads live in the cache file and are read on demand (3.7).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-1, L-3 and L-8. In the M2R-11 note above, read "in the history file" for "in the cache file": every version's row, heads included, is in the append-only history file (3.7, 6.2). Step 10 lists what a snapshot answers, not what it keeps in memory. In memory the layout keeps, among other tables, node rows, the head rows of nodes that are not Deleted with their chunk lists, and a per-folder index by collision key only, with no index by rendered name (`Stat` looks names up by collision key) and no content digest; counted bases, slots and placement-since are derived (layout 2.2). A version that is not a head has its chunk list read from the history file, not from its put's segment (L-8, 5.7).)*

### 3.4 Queries for the engine and M3

- `Descends(h, b)` is true when `h` equals `b`, or when a chain from `h` back to `b` over counted bases exists with every version on it present (design 7.2: "A head descends from B only if every record on the path from B to H is present in the merged graph"). With step 2's replacement, a refused version on the path is skipped (R7-16). One chain is enough [judgement]. The walk keeps a visited set and stops at absent versions.
- `HeadSetDigest(n)` is the SHA-256 of the node's heads, sorted, each followed by one byte that is 1 when an applied discard names it. Delete heads are included. Commit compares it between the planned snapshot and the refreshed one (4.2).
- `Group(v)` returns the members of `v`'s group, so a commit replaces all of them (4.2, M2-D12).
- `Chunk(id)` finds a chunk named by some head, with its location, key id and the segment or pack that holds it. Only heads are indexed [judgement: reuse of history's chunks is rare, and the index costs memory].
- `Canonical()` gives the tree listing of proposed F-211: one line per node that has a version, in byte order, with the node id, state, kind, winner version id, rendered path (the rendered names' bytes in hex, so the listing is ASCII), the representatives of conflict groups by version id, and for a waiting node its missing parent id. Conflict-copy names are not in it: M3 fixes them per device (C4).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. Each conflict representative in the listing also carries its rendered folder, and its missing parent id while it waits.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. `Canonical()` builds the listing on demand; the snapshot does not keep it.)*
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session, after the slice 2 review (finding rules/design-3.3-not-noted-for-draft6-amendments): F-211, as draft 6 of the specification amended it on 2026-12-10, has a node line for each node that is live, deleted or kept for its children (3.3 step 7). So read "one line per node that is live, deleted or kept for its children" for "one line per node that has a version". A node with versions but no head is unknown (the note of this date beside step 7) and has no line, in either tree.)*

### 3.5 Why the result does not depend on order

Every output is defined on the final set of entries, the refused-version map and the release set:

- duplicates are removed by version id (step 1);
- whether a base counts depends only on which ids are present and which node they belong to (step 2);
- heads are a set difference, and applied discards a set union with one rule over the whole set (steps 4 and 5);
- groups are a partition by a key, and representatives, winners and collision order are maxima or sorts under strict total orders; version ids and node ids are unique, so no ties remain (steps 6 and 9);
- the cycle rule picks, in each cycle, its latest edge, which is a property of the cycle, not of any arrival order (step 8);
- a version's `Home` is the smallest holding segment, a property of the set.

Nothing reads arrival order, so permutations and duplications cannot change the result.

The cycle rule equals the greedy one: each folder has one parent edge, so the graph's cycles are disjoint, and an edge not on a cycle can never close one. Adding a cycle's edges in ascending order closes it exactly when its latest edge is added, so the greedy pass skips exactly the latest edge of each cycle.

An incremental merge equals a fresh merge if every derived value that an added or removed entry can touch is recomputed from the stored set: the node of each entry, the nodes whose versions its bases name, their folders and ancestors (step 7), every folder placement when any folder's placement changed (step 8), and the collision groups of the folders touched (step 9). Removal must equal a fresh merge of the smaller set; acceptance needs it when a merged segment is later refused (design 8.5, "The other order"). The property tests check all of this (11.4).

Two devices with the same admitted record set, the same refused-version map, the same released orphans, the same names profile and the same Unicode tables produce byte-equal `Canonical()` output. That is the form invariant (2) is tested in (section 8, M2-D39). The refused-version map can differ between devices: a device that never saw a refused segment, because it vanished first, cannot map an accepted edit's refused base, and shows an incomplete view for that node until the person acts (a residual, section 13). Collision keys depend on the Go release's Unicode tables (`names.ProfileID` does not pin them), so the cache records them (6.2) and the tree's tests use only characters that fold the same way under Unicode 15 and 17 [judgement].

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-24. Read "shows a conflict copy that devices which saw the refused version do not show" for "shows an incomplete view": on such a device the accepted edit's refused base is only a pending name, so the refused version's accepted ancestor stays a head and differs from the edit. The residual is item 13 of 13.1.)*

### 3.6 Incremental merge and removal

`Merge(prev, in)` keeps prev's tables and copies only the pages it changes: each table is cut into fixed pages of 1,024 rows, and a new snapshot shares every page it does not change [judgement]. That keeps "immutable, shared, not copied" (design 5.2) without copying 200,000 nodes on every merge. A merge of one new segment of k records costs about O(k), plus the folders it touches, plus one cycle walk over the folders when a folder's placement changed. Removal deletes the entries of the removed segments that no other segment holds, and recomputes as above.

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-3, L-9 and L-10 and conditions LR-1, LR-2, LR-3, LR-17 and LR-19. Pages stay 1,024 rows, but a row now holds only what its record fixes: heads, counted bases, placement-since, a move's content and `Home` are derived, on the fast path from the heads in memory and on the slow path from the node's whole chain in the history file (L-3). A node sent down the slow path costs a read of that chain, up to about 17 to 20 MiB for a file autosaved every minute for a year [judgement], plus a working memory whose form slice 2 fixes and measures (layout 3.2, LR-17). The incremental merge, removal and the fresh merge follow layout sections 3, 5 and 6, with three conditions: removal treats a discard as an entry with its own holders and tombstone, so a removed segment's discards stop applying (LR-1); steps that the engine publishes end only at segment boundaries, and the cache key lists only segments the snapshot holds in full (LR-2); and a node that becomes Deleted takes the slow path (LR-3). The fresh merge at the year scale is a `Builder` (L-9). Removal reads the history file once, in file order; accepting the folder, or removing more than a quarter of the records, is a rebuild instead (L-10), with LR-19 on tombstones.)*

*(Note beside the original, 2026-12-11, by an agent for the main Claude session: findings equivalence/deep-chain-quadratic, hostile/deep-chain-walks, equivalence/waits-multi-scan-quadratic and hostile/placement-scans-waits (MAJOR) and hostile/recovered-name-per-stat (MINOR) of slice 2's review. As built, the incremental placement (`placeIncremental`) repeated a walk or a scan for each row it handled: it walked from each row it placed again up to the top of the folders above it with a visited set of its own, so one merge of a chain of n nested folders read about n times n / 2 rows; it scanned every row the previous snapshot kept waiting, and every row it showed in `Recovered`, for each node whose kind changed and each deleted folder whose kept state it asked about, and the waiting rows again for each row whose status changed; it read every head of every node with two or more heads for each such deleted folder; and `Changes`, `Canonical` and `Conflicts` walked up to the orphan root from each node that waits. A key holder chooses all these sizes: a chain of 8,000 folders merged in one call took 1.74 s, and 20,000 waiting files, then their 20,000 folders in one merge, 2.21 s [measured on commit `5fdb828`, Apple M4 Max, Go 1.26.0, one run each, the chain's the best of three]. Now the walks of a pass share one colouring, as the full pass's do; the waiting rows, the rows in `Recovered` and the parents that the heads of nodes with two or more heads name are indexed once in a call, when it first needs one, and a node's conflict copies are read once in a call; and a pass that renders many nodes remembers each missing parent id it found for every row it walked through. The same two merges take 14 ms and 68 ms [measured, as above], and the result of every merge is unchanged: the property tests, the golden trees and `TestCodeVersionPinned` pass as before. So the cost stated above holds with one addition: a merge that needs one of these indexes reads that list once, the whole list, as `Changes` already read the waiting rows and the heads of the nodes with two or more heads once a merge. The one walk up the folders that the cost allows a merge stays, so a chain that arrives in many small merges is walked once by each: merged 16 records at a time, as Open's catch-up merges, a chain of 8,000 folders reads 4.0 million node rows in all, where commit `5fdb828` read 34.0 million [measured, as above]; ending that needs a way to know that a walk up from a row cannot meet a changed one without walking it, which this change does not add. `TestPlacementWalksChainsOnce`, `TestOrphanRootFoundOnce`, `TestStatusesReadWaitsOnce`, `TestChildrenPrevReadsListsOnce` and `TestSupportedReadsCopiesOnce` count the node rows a merge reads at two sizes. Recovered's name (F-210) was also looked for again by each `Stat`, `Collides` and `RecoveredName`, one try for each root name that takes one of its names, 30 ms with 40,000 such names [measured, as above]; the snapshot now keeps it, found by the Builder, by `Decode` and by a merge that changes the names shown in the root (`TestRecoveredNameKept`), and `Stat` of a node that shows with a collision suffix looks only at the members of its group whose node id begins with the suffix's bytes (`TestStatFindsSuffixedNameByID`).)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: findings tests/tests/statuses-cost-test-blind-to-prefix-scan and tests/tests/cycles-first-pass-untested (MAJOR) and tests/hostile/recovered-name-per-stat-unsuffixed-member (MINOR) of the review of slice 2's fixes. The tests named above counted only the rows that code reported to their hook: a scan of the waiting rows that read every row and reported only those it kept, as commit `19c4170`'s did for each row whose status changed, left `TestStatusesReadWaitsOnce` green while the merge was quadratic again, and the walks over the previous snapshot's edges, the first of the placement's two passes over cycles, were not driven by any test with many rows that existed before. The incremental placement now reads the previous snapshot's waiting rows and the rows it showed in `Recovered` only through two accessors that report every row they hand out, and `TestStatusesReadWaitsOnce` and `TestChildrenPrevReadsListsOnce` check, in the source, that it reads those lists nowhere else; `TestPlacementWalksChainsOnce` adds a merge that gives every folder of an existing chain a new version in place, at 512 and 1,024 folders. And `Stat` of the member of a collision group that keeps its stored name reads only the members that show with no suffix, which the folder index now keeps first among their hash's entries (the note of this date beside the layout's 2.2), instead of every member of the group; `TestStatFindsSuffixedNameByID` counts it.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding tests/cost-source-check-reads-one-file (MINOR) of the skeptic's check of commits `cd01346` to `4a505ee`. The source check of the note above read `placeincr.go` alone: commit `19c4170`'s scan of the waiting rows, moved into a `Snapshot` method of `folder.go`, passed both tests while that merge took 153.8 ms at 16,000 waiting files, against 17.4 ms [measured by the check, best of 3]. The check now parses every non-test file of `internal/tree`, and only the functions it names may read the waiting rows or the rows shown in `Recovered`: the two accessors that report every row they hand out, and functions that read their list at most once a call, which only reading their code shows. A call that hands `rowRecovered` to a function that passes it on to `folderSpan` counts as a read. It does not see a scan written inside a function it names, a named function called once for each row, or a folder row computed some other way; `wantListsReadThroughCounters` lists these.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding round-d/tests/cost-tests-miss-scans-outside-the-two-lists (MAJOR) of the review of the commits no reviewer had read. The note above understated what the two tests miss. Their count held only the rows that code reported to it, and the source check sees only reads of the two lists, so a scan of every node row's waiting flag in place of the index's lookup, or that lookup made a filter of every entry of the index, left both tests green with the counts of the commit before, while the merge in which a waiting chain's parent arrives took 178.2 and 152.4 ms, where it took 19.9 ms, at 16,000 waiting rows [measured by the review, one run each]. The count now holds what is read, not what code reports: every node row the node table's accessors hand out, which they log while a test sets the hook, and every entry of the placement's indexes of node rows that a lookup examines, which only an accessor that reports it reads; so a scan repeated for each row is counted whatever its form, and both variants fail both tests. Only the node index reads node rows unlogged, since its probes meet rows that merely share a probe chain, and the source check, now the second line, names the functions that may read node rows or index entries uncounted, beside those that may read the two lists. It parses the files on disk, so a change it should see is made to the files, not through `go test -overlay` (finding cuts-memory-tests/tests/source-check-break-lines-need-disk). Neither sees a scan, repeated for each row, that reads no node row and no index entry: of a list or table that holds node rows' numbers, such as the waiting rows inside a function the check names, the head rows, the folder index's entries or the nodes with two or more heads, compared by number alone; `wantListsReadThroughCounters` lists these. The count also showed the folder index's comparison reading the node rows of entries of other folders; it now reads two node rows only for entries of one folder and one hash.)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session, the writer of the note above: among what neither sees, read also a scan, repeated for each row, written inside a function that the check lets read node rows or index entries uncounted, such as a search of every node row in `Snapshot.nodeRowOf` through the unlogged id; `wantListsReadThroughCounters` now lists it.)*

### 3.7 Cost and memory

These numbers are estimates [judgement], from measurements a reader made while preparing this draft [measured, section 9] and from the design's scale of "200,000 files" (11.4) and "100,000 segments" a year (6.4).

- **Versions.** About 0.5 to 1.5 million after a year: 200,000 first puts, then 100,000 segments of an assumed 3 to 10 records each. A version row holds a 32-byte id, a 32-byte content digest for file versions, a node row number, written time, `Home` as a segment row number and index, counted bases as row numbers, and placement-since: about 80 to 110 bytes. A Go map keyed by 32-byte ids measured 56 to 84 bytes per entry, so the id index is instead a copy-on-write B-tree (a sorted tree of pages, where a change copies only the pages on its path) of 8-byte prefixes with row numbers, checked against the full id: about 14 bytes per version. An insert costs O(log n) and copies one leaf of 1,024 entries and the path above it, so 3.6's cost per merge holds; a sorted array would move up to 1.5 million entries per insert [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. Read "0.5 to 1.2 million" for "0.5 to 1.5 million" (200,000 plus 100,000 times 3 to 10), and 1.2 million for 1.5 million in the B-tree sentence.)*
- **Nodes and names.** About 100 bytes per node and about 40 bytes per stored name: some 28 MB at 200,000 files.
- **Head chunk lists.** About 60 bytes per chunk, so some 15 MB for 250,000 chunks.
- **CPU.** A fresh merge is linear in records and base ids, plus sorting and one collision key per name. `CollisionKey` measured 0.33 µs for an ASCII name and 1.55 µs for an accented one, so 0.07 to 0.31 seconds for 200,000 names. A fresh merge of a year is estimated at 1 to 2 seconds.
- **Total for the tree.** About 60 to 110 MiB at 200,000 files with a year of history. The 150 MiB budget covers the whole agent. M3's state table comes out of it too (spike (c) saw about 229 bytes per entry, so about 44 MiB at 200,000 files), and so does the engine's cache of inline tables (at most 8 MiB, 5.7). At the upper end of these estimates the total passes 150 MiB, so only M2's measurement settles it (9.5), and 9.6 says what is cut first.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. The items above add up to more than this total: versions 47 to 149 MB (row plus index), nodes and names 28 MB, head chunk lists 15 MB, about 86 to 183 MiB [judgement]. Add the dedup chunk index, 4 to 21 MB depending on its form; the segment table behind `Home`, about 8 to 13 MB; and the engine's seen set, about 15 to 25 MB [judgement]. M2's share of the 150 MiB is about 98 MiB: 150 less M3's 44 MiB and the 8 MiB inline cache, before the rest of the agent [judgement]. The corrected estimate passes that share across the whole range, so 9.6's first cut becomes part of slice 2's layout: non-head version rows live in the cache file and are read on demand through one interface, while nodes, names, head rows, head chunk lists and the 14-byte id index of every version stay in memory. Residual: even so the estimate is about 98 to 137 MiB [judgement], which can still pass M2's share at the upper end; only 9.5's measurement settles it. `Descends` and `Content` on non-head history get slower, and slice 2 measures that too. This layout gets its own short review before slice 2's code.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-38. Read "only M2's measurement settles M2's share" for "only M2's measurement settles it"; the agent's budget is settled when M3 measures the whole agent (9.5).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-1 and L-2 and conditions LR-14 and LR-16. The short review that M2R-11 asks for has run: `docs/design-m2-tree-layout.md`, verdict GO_WITH_CONDITIONS, accepted by the main session on 2026-12-09. Its layout departs from M2R-11's remedy (L-1): only the current tree stays in memory, and the row of every version, heads included, goes in an append-only history file in the vault's state folder, `tree.store-<generation>`, read through the tree's `Store` interface, which is M2R-11's "one interface" (layout 3.3). No index of every version is kept in memory: a Bloom filter answers "certainly absent" without a read, and the version queries name the node (L-2). Its estimate for the tree and the engine together is about 81 to 86 MiB at the year scale [judgement], in place of the remedy's 98 to 137 MiB, within M2's share of about 98 MiB, provided slice 4 keeps each seen-set row to 88 bytes (LR-16). The margin is thinner than its stated 12 to 17 MiB once its MINOR cost conditions are counted: a few rare or passing moments reach or pass the share, and at the design's rates M2 passes it during a second year, about 100 to 108 MiB by its end [judgement], as segment and seen rows grow until M8 prunes them (layout 2.3 and section 12; LR-14).)*

## 4. The commit path

### 4.1 The API

```go
package engine

// Commit writes b as one segment, after refreshing, and returns what it wrote.
// planned is the snapshot the caller planned b from (design 5.2).
func (v *Vault) Commit(ctx context.Context, b *Batch, planned *Snapshot) (Receipt, error)

// SplitBatch splits b, at unit boundaries, into batches that each fit one
// segment by the worst-case estimate of 4.6. A unit that cannot fit alone
// gives ErrFileTooLarge for its first op.
func SplitBatch(b *Batch, p ChunkParams) ([]*Batch, error)

type Batch struct{ Ops []Op }

type OpKind uint8

const (
	OpPutFile OpKind = iota + 1
	OpPutFolder
	OpMove
	OpDelete
	OpDiscard
	OpRaiseMinWriter
)

// Op is one change. Base lists what the caller's plan replaces; the engine
// adds the other members of each named version's group (M2-D12).
type Op struct {
	Kind       OpKind
	Node       format.NodeID // zero for a new node: the engine draws one
	Parent     format.NodeID
	Name       string
	Base       []format.VersionID
	Content    io.Reader    // OpPutFile: the file's bytes
	Size       int64        // OpPutFile: the size the caller read; a different count fails the batch
	Stable     func() error // OpPutFile: called once Content is read to its end; an error fails the batch (4.4)
	Modified   int64
	Executable bool
	Target     format.VersionID // OpDiscard
	Level      uint16           // OpRaiseMinWriter: at most this build's level (F-184)
	Unit       int              // ops with equal non-zero Unit are never split apart (rows 20 and 21)
}

// Receipt is returned only when the segment is in the vault folder.
type Receipt struct {
	Segment  wire.ObjectID
	SHA256   [32]byte
	Tag      [16]byte
	Seq      uint64
	Versions []format.VersionID // one per op, in op order
	Nodes    []format.NodeID    // one per op; drawn ids for new nodes
	KeyID    [16]byte           // the key the chunk ids were computed under
	Chunks   [][]format.ChunkRef // per op; the chunk list of each OpPutFile, for M3's digest (7.2.1)
}

var (
	ErrStale          = errors.New("engine: the vault changed since the plan was made; plan again")
	ErrBatchTooLarge  = errors.New("engine: the batch does not fit one segment; split it")
	ErrFileTooLarge   = errors.New("engine: the file's chunk list does not fit one record")
	ErrContentChanged = errors.New("engine: the file changed while it was read")
)

// StaleError lists the nodes whose heads changed; errors.Is(err, ErrStale).
type StaleError struct{ Nodes []format.NodeID }

// OpError names the op that failed the whole batch.
type OpError struct {
	Index int
	Err   error // ErrFileTooLarge, ErrContentChanged, or a read error
}

// WriteStop says why the vault takes no writes now; nothing was written.
type WriteStop struct {
	Reason StopReason
	Detail string // for logs and doctor; never a file name above debug level
}

type StopReason uint8

const (
	StopLockedNewKey StopReason = iota + 1 // F-082, proposed F-224
	StopLockedWeakerSettings              // F-191
	StopLockedOtherBuild                  // F-165
	StopReportOnly                        // design 6.6, proposed F-222
	StopOlderVault                        // design 5.6, proposed F-223
	StopNeedsNewerWriter                  // F-189
	StopNewerFormat                       // F-036
	StopStateNewer                        // design 8.6: a local file of a newer schema
	StopStateDamaged                      // 6.1: both copies of a durable local file cannot be read
	StopCreateOnlyUnsupported             // F-157
	StopLayout                            // proposed F-198: an entry breaks the exact-name rule
	StopProviderFull                      // design 7.5: a write failed for lack of space; one Commit every 10 minutes tries again
)
```

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. `Op.Stable`'s comment becomes: called before each pack that holds this op's chunks is written, and once `Content` is read to its end; an error fails the batch (4.4).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-29. A new node's id is drawn inside Commit, so an op cannot name as its parent a folder created in the same batch, and a new nested tree would take one commit per level, each behind the floor. An op may name such a parent, for example through a `ParentOp` index resolved after step 5 of 4.3, or the caller may draw new node ids itself; `SplitBatch` keeps such a parent in the same or an earlier part.)*

### 4.2 The contract

- **The per-vault gate** (design 5.1: "one mutex and a context"). Every method of `Vault` except `Snapshot`, `Read`, `Content`, `MatchContent`, `ReadRefused`, `Status` and `KeyForKeychain` holds it for its whole run (5.1), so a commit's view cannot change between its refresh and its last state write, and two commits never interleave: one device's sequence chain stays unbroken. `Close` cancels the context, then takes the gate once the holder has let it go.
- **Inputs.** A batch, and the snapshot the caller planned it from. Bases are the caller's, taken from what the mirror last saw (design 5.6); the engine checks nothing about them except the stale-view rule below. A base that is not a head (plan row 5) or not in the merged graph (row 13) is legal: "a commit only adds a version" (design 7.2).
- **Output.** A receipt, returned only after the segment is in the vault folder (4.9). The caller updates its base only then (design 5.6, SC-15).
- **All or nothing.** One call writes one segment or nothing (proposed F-232). A failure of any op fails the whole batch, with an `*OpError` naming it [judgement].
- **ErrStale (proposed F-229).** Let N be the node ids the batch's ops name, new nodes excepted (their ids are fresh, so they have no heads). After its refresh, Commit compares `HeadSetDigest(n)` of the refreshed snapshot with that of `planned` for every n in N. Any difference returns a `*StaleError` before anything is written, so ErrStale never leaves a pack behind. The digest covers applied discards, because a discard changes what the person sees and so what a plan should do (M2-D13). Parents of the ops are not compared: design 5.2 says "any node in the batch", and a parent changed meanwhile never loses data (a deleted parent is kept for its new child, 3.3 step 7). The engine does not retry; the caller re-plans, with its own bound (design 5.2's "bounded retries"; three tries, then the node waits for the next cycle, is M3's [judgement]).
- **Group bases (proposed F-230).** For each base id that is a member of a group in `planned`, the engine adds the group's other members, up to the 256 ids a base holds (the field table of specification section 7). Without this, an edit of one member of a collapsed group leaves the others as heads that now differ from it, and a conflict copy of old content appears that nobody made (M2-D12).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-3. F-230 widens only the bases of puts and deletes, which hold up to 256 ids. A move holds exactly one base (M1 decoder): the engine writes it with the caller's base and, in the same segment, one discard of each other member of that base's group in `planned`. A discard whose target is a member of a group of several members is written as one discard per member. These extra records belong to the op's unit, so `SplitBatch` never separates them, and 4.6's estimate counts up to 255 discards for such an op. `Receipt.Versions` still gives one id per op: the move's. Residual: the other member stays a head, though discarded; if the node later becomes void (3.3 step 5), it shows again as a copy until the void is resolved. Nothing is lost.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. All copies gone: let K be node n's kept heads in the refreshed snapshot. If the batch's discards of n name every member of K (K not empty), Commit writes, in their place, one delete of n whose base names every head of n (up to 256; more needs two commits, as in 3.3 step 5). Each of those discard ops gets that delete's version id in `Receipt.Versions`. A batch that discards only some kept heads is written as given. So deleting a file and its conflict copy in one go deletes the file, instead of making the node void and bringing both copies back on every device.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-22. The engine also adds to a put's or delete's base the node's heads that an applied discard names in `planned` (3.3 step 5).)*
- **Refusals before anything is written.** Commit returns a `*WriteStop` and writes nothing while any of these holds (design 7.5, "Which states stop writes"): any Locked state (new vault key, F-082 and proposed F-224, which also lasts as long as the merge hold, 7.6; weaker settings, F-191; another build, F-165); report-only; "an older vault is being served"; an effective minWriter above this build's level (F-189); a merged newer-format segment (F-036); a local state file of a newer schema, or a durable one whose two copies are both damaged (section 6); a vault folder that cannot make create-only writes (F-157); or a vault folder whose layout breaks proposed F-198 (`StopLayout`). "Provider full" (design 7.5) is set when a write fails for lack of space, and `Status` shows it. While it holds, Commit refuses before writing, except that one Commit every 10 minutes tries again [judgement]; the first write that succeeds ends the state. Design 7.5 stops writes in this state but gives it no way out, and only a write can show that space is back (M2-D67). The Paused states about the mirror are M3's; the engine does not know them.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. A retry under Provider full reuses the packs the failed attempt wrote (4.4), so it writes only what that attempt did not and cannot loop on the space just freed.)*

### 4.3 The steps, in order

1. Take the gate. If the device sealed a segment less than 5 seconds ago, release the gate, wait on the clock's timer (`Clock.After`, 5.1) until the floor allows, and take it again (4.6). The wait ends early if ctx ends.
2. Refresh (section 5.3): `keys/` first, then segments. The view the batch is checked against is never older than this refresh.
3. Check the refusals of 4.2, then the stale-view rule.
4. Check the size estimate of 4.6. A batch over it gives `ErrBatchTooLarge` before any chunking.
5. Draw node ids for new nodes (`seal.Source.ID`, never all zero, F-125).
6. Chunk and dedup each `OpPutFile`, in op order (4.4), and call its `Stable` check once its content is read. New chunks go to the inline buffer while F-109's limits hold, and spill to packs once they do not (4.5). Full packs are written as they fill (4.9 step 1).
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. `Stable` is also called before each pack that holds the op's chunks is written (4.4).)*
7. Build the records (`format.EncodeRecord`, F-172): written times from the engine's clock (F-128, F-179); a move with exactly one base; a delete with its base; a discard with node and target; a raise-min-writer at most at this build's level (F-184).
8. Fork check (4.8). Adopt a fresh tag if needed.
9. Build the segment body (4.7) and seal it with `format.EncodeSegment` under the current key. During an unresolved key fork the current key is F-085's winner [judgement].
10. Write the segment (4.9 steps 2 to 4), merge its records into a new snapshot, persist state, publish the snapshot, release the gate, and return the receipt.

Chunking runs under the gate [judgement]. That keeps one view per commit and leaves no window in which the key could change between chunking and sealing. A large file holds the gate for as long as it takes to read; M2 measures this with the small-file benchmark (9.4), and a "prepare outside the gate" step can come later if needed.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-41. The small-file benchmark does not measure this; 9.4 adds a case that reports the gate hold for files of 1, 4 and 12 GiB. While the gate is held no refresh runs, so the time before a key replacement or a rollback is noticed (design 8.5) grows to the read time.)*

### 4.4 Chunking and dedup

- Each file is cut with `engine.ForEachChunk` and `DefaultChunkParams` (256 KiB, 1 MiB, 4 MiB; spec decision 23, still open). The engine counts the bytes. A count that differs from `Op.Size` fails the batch with `ErrContentChanged` for that op, and M3 retries the file once it is quiet (design 5.6). An empty file has no chunks (F-135).
- **Stable across the read.** Design 5.6 commits a file only if its "size and time [are] stable across a read", and the read is the engine's. So once `Content` is read to its end, the engine calls `Op.Stable`, which M3 sets to compare the file's size and modification time with those it saw before the read. An error fails the batch with `ErrContentChanged` for that op, so a file rewritten in place at the same size while it was read (a database, a disk image) is not committed as bytes that never existed together (M2-D62). An edit that keeps both size and time during the read is not caught, the residual SC-29 names.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. `Op.Stable` is called before each pack that holds that op's chunks is written, as well as at the end of the read, and a byte count already above `Op.Size` fails at once. So a file that changes while it is read is stopped within one pack (16 MiB).)*
- Chunk ids are computed under the key that will seal the chunks (F-045, `format.ChunkIDOf`).
- **The record cap.** A chunk list holds about 16,000 entries in a record of at most 1 MiB (design 6.4, F-119), counted at the largest entry, a location-0x01 one. The engine refuses a file with `ErrFileTooLarge`, before reading it, when even chunks of the largest size (4 MiB) would pass that count: about 62 GiB and up. A file whose worst case (every chunk of the smallest size, 256 KiB) would pass it, about 4 GiB and up, is first run through the chunker without sealing or writing anything, only to count its chunks; if the count passes the cap the file is refused, and only otherwise is it chunked for real. Both passes stop at the first chunk past the cap. So a file that cannot fit costs at most one read and writes no pack (M2-D61); design 7.6 already asks the person before the first commit of a file over 2 GiB. The caller lists a refused file as a named skip (design 7.6) and commits the rest.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-41. A file whose worst case passes the cap but which fits, from about 4 GiB up to about 16 GiB at the default 1 MiB average, is read twice under the gate: once to count and once for real. "At most one read" holds only for a file that is refused.)*
- Each chunk is placed by the first of these that holds [judgement for the order]:
  1. It is already placed by this commit: reuse that placement. A `PackBuilder` already returns an existing entry within one pack (M1 code), and the engine keeps its own map across the packs and the inline buffer of one commit.
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. A step comes between items 1 and 2: within one session, and for at most 1 hour, a chunk may be reused from a pack this device wrote in a failed attempt, found through a per-session map of chunk id to pack location and checked by F-096 in that commit as for any pack (M2-D46).)*
  2. A head's chunk in a pack, under the same key (`Snapshot.Chunk`), reused only if F-096 holds now: the pack is present and its bytes hash to its id, its footer authenticates, the footer lists the chunk with the same offset, sealed length and plain length, and the pack's key id is the key the chunk id was computed under. The first check of a pack reads it whole (at most 32 MiB) and opens its footer with the new footer-only opener (`format.OpenPackFooter`, 2.1). The result is kept by object id for at most 10 minutes, and only while each commit's listing of the pack's shard shows the file still there with the same size and modification time; otherwise the pack is read and checked again [judgement]. This departs from F-096, which asks that the pack hash to its id at the time of reuse: within those 10 minutes a pack replaced in place by other bytes of the same size and time would pass, and new versions would name chunks nobody can read until M3 heals them (5.7). Reading every reused pack whole at every commit would cost up to 32 MiB per pack per commit (M2-D63; a proposed note beside F-096 and F-114).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. The 10-minute trust is withdrawn. A pack is read whole and checked by F-096 once in each commit that reuses it; a pack checked earlier in the same commit counts; if any check fails, the chunk is stored again (F-096's last sentence). The sentence "This departs from F-096 ... until M3 heals them (5.7)" no longer applies, and was not true: 5.7 feeds M3's heal only packs that are missing or too short, so nothing would heal such a version and nobody would be told. No note beside F-096 or F-114 is proposed. If 9.4 shows the cost matters, a cheaper check (read the header and each reused frame by range and open it with `format.OpenPackFrame`) can go to the owner then, as a note beside F-096.)*
  3. A head's inline chunk in another merged segment, under the same key, reused as a location-0x03 entry only if F-114 holds: that segment is present, hashes to its id, authenticates, and its inline table holds the chunk with the same plain length. The engine merged that segment, so it was checked then. The same 10-minute rule applies: within it, a listing that shows the segment at its size and time is enough; after it, the segment is read and checked again (M2-D63).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. The same holds for F-114: each source segment is read and checked once in each commit that reuses its inline chunks; the 10-minute rule does not apply.)*
  4. Otherwise the chunk is new.
- Reuse comes only from packs and segments that merged records name, so "any reference is a record in a visible segment" (design 7.4) holds. A pack named in a visible `intent` is never a source; in format 0 an `intent` makes its segment newer-format (F-123), so its records never reach the tree.
- Different keys never dedup (F-096's last clause): after a key replacement, chunks are stored again under the new key.

### 4.5 Inline or pack, and the caps

- **F-109.** A commit's new chunks go inline when they total at most 1 MiB of plain bytes and number at most 4,096 (F-110). Otherwise all of them go to packs. The inline buffer holds new chunks while both limits hold; the first chunk that would pass either moves the whole buffer into packs, and the rest of the commit follows it there.
- **Inline.** Each inline chunk is named by a location-0x02 entry of the same segment (F-113), and chunk ids in the table are unique (F-110).
- **Packs.** One `format.PackBuilder` at a time. A pack is closed when the next chunk would take it past about 16 MiB [judgement; the specification calls 16 MiB "a target, not a rule"], and always before 32 MiB or 65,536 entries (`ErrPackFull`, F-097, F-098). Each pack chunk's entry is location 0x01 with the pack id, offset, sealed length (plain length + 40) and plain length (F-126, F-127).
- **Other caps** (design 6.4, F-117, F-119, F-107, F-108): a record at most 1 MiB; a sealed segment at most 16 MiB; at most 256 base ids; a device label of at most 64 bytes, cut at a UTF-8 boundary before sealing (the encoder refuses a longer or invalid label, F-107, F-177) [judgement]; a seen list of at most 1,024 entries (4.7).

### 4.6 The batching floor, and batches too large for one segment

- **Floor (proposed F-231).** A device writes at most one segment every 5 seconds [judgement in design 6.4]. Commit waits for it (4.3 step 1), measured on the monotonic clock. M2 does not merge separate Commit calls into one segment [judgement]. M3's planner already commits everything one poll found as one batch, so a queue in front of the gate would gain nothing while there is one planner; and a commit that returned before its segment is written would break design 5.6's rule that the caller updates its base only on success. The measurement workload's own arithmetic shows the floor alone misses the target of 10,000 segments a month (9.3), so the "quiet-coalescing window" of design 6.4 goes into M3's planner: it commits after the mirror has been quiet for that window (M2-D14).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-29. That claim holds for a new nested folder only once an op can name a parent created earlier in the same batch (4.1).)*
- **One commit is one segment (proposed F-232).** Specification section 11 asks how a commit too large for one segment is split "while staying all or nothing". M2's answer: it is not. A commit is one segment. Before any chunking, the engine estimates the body by the worst case: each op's record with as many chunk-list entries as `Size / MinSize + 1`, each at the largest entry size, but never more than the 1 MiB record cap (a larger list fails that op with `ErrFileTooLarge`, 4.4), plus the largest inline table (1 MiB and 4,096 entries) and a full seen list. Over 14 MiB [judgement, leaving room under the 16 MiB cap], Commit returns `ErrBatchTooLarge`, and the caller splits the batch with `SplitBatch` at unit boundaries. Units keep together what must be atomic: all ops on one node, and the pairs of plan rows 20 and 21 (a discard with its move or its put). Each part is its own commit, with its own stale check and floor wait. Every state between two parts is a valid tree that loses nothing: a folder deleted before its children shows as kept for them until the next part (3.3 step 7). A format mechanism that makes several segments one commit would need a new must-understand record, vectors and rules, for no case this design needs (M2-D15).

### 4.7 Sealing, tags, sequence numbers and the seen list

Each segment body carries (F-101 to F-108, F-197):

- the writer level, this build's level (F-101);
- the device's current tag: 16 random bytes, never all zero, only inside the sealed block (F-100, F-102);
- the sequence number: one more than this device's last published segment of that tag, counting its own segments that were later refused (F-103). It never comes from the per-tag highest of the seen set, which leaves refused segments out (R7-21), so a device never reuses a number it published [judgement]. Only an abandoned segment's number, which never reached the folder, is used again (4.9);
- the previous-segment hash: the full SHA-256 of this device's previous segment of that tag, all zero for sequence 1 (F-104);
- the time, from the engine's clock (F-106, F-179);
- the device label, given by the caller (it is the platform's, M4), cut to 64 bytes at a UTF-8 boundary;
- the seen list (F-197, F-108): for each other tag, the newest sequence number among this device's merged segments of that tag. Held, waiting, refused and newer-format segments do not count. Entries are in ascending tag order. With more than 1,024 tags, the 1,024 tags merged most recently are kept [judgement];
- the inline table, then the records.

### 4.8 Fork detection and a fresh tag

- **Rule (proposed F-228).** Before sealing, the engine looks for an admitted segment carrying its current tag whose SHA-256 is not in its record of own segments. If it finds one, at any sequence number, it adopts a fresh tag: a new `seal.Source.ID()`, sequence 1, an all-zero previous hash. The old tag and its own segments stay in the record (R7-1).
- **Why any sequence number.** Design 6.6 and F-102 ask only about "sequence N or more". If two clones of one disk image each write sequence N before seeing the other, each later sees the other's N, which is below its own next number, so neither would ever change tag, and one tag would carry two chains for good. Checking any sequence number covers both orders (M2-D16; proposed notes beside 6.6 and F-102). Both chains stay merged as data (design 6.6).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-59. F-102's own words are "with its next sequence number or more (design 6.6)".)*
- **Only admitted segments count.** A refused segment that merely carries this device's tag changes nothing (F-185, R7-1).
- **Lost local state.** A device whose record of own segments is gone cannot tell its segments from a clone's, so it draws a fresh tag before its next write [judgement].

### 4.9 Write order and crash safety

1. **Packs.** Each pack is written with `PutNew(KindPack, "<xx>/<hash32>.ccp")` as it fills. `ErrNameTaken` (another file has that name) means the pack is built again with a fresh salt, which gives new bytes and a new name (F-156). `ErrCreateOnlyUnsupported` stops writing (F-157). After each write, the engine lists the pack's shard and checks that the name is there at its full size (design 5.6, proposed F-227).
2. **Write-ahead.** The engine computes the sealed segment's SHA-256 and object id and records them in its own-segment record as "pending", with the tag, sequence number and key id, and for each record its version id, node id and kind, plus the exact bytes of each `delete`, `discard` and `raise-min-writer` record, flushed to disk (6.3). This is R7-1's "SHA-256 of every segment the device seals", written before the segment can exist. The per-record facts let accepting the folder name this device's versions that left the folder even when no tree of this session held them (7.7), and let reversal work after the segment itself is gone (7.5) (M2-D60).
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. The per-record facts go into the segment's write-once facts file, written in two copies, and then the "pending" line; the shard holds only the per-segment line (6.2).)*
3. **Segment.** `PutNew(KindSegment, "<xx>/<hash32>.ccj")`. On `ErrNameTaken`, seal again with a fresh salt and replace the pending hash, keeping the first one too (the crash table says why). On any other error nothing is committed and the packs stay as unreferenced files.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-23. M1's `PutNew` can return the folder flush's error after the rename has already put the segment at its name (F-182). So after any `PutNew` error other than `ErrNameTaken`, the record stays "pending", and before the next commit, as at the next start, the engine lists the segment's shard: if a file has the pending object id, the record becomes "published", and the session never reuses its sequence number.)*
4. **After success.** Mark the record "published", advance the next sequence number and previous hash, add the segment to the seen set, merge its records, persist, publish the snapshot, return the receipt.

| A crash after | What is left | At the next start |
|---|---|---|
| nothing written | nothing | nothing |
| some packs | packs no segment names | nothing; the vault grows, since nothing deletes before M8 (design 7.4) |
| the write-ahead | packs and a pending record | no file has the pending object id: the record becomes "abandoned" and its hash stays among the own segments; the next commit reuses that sequence number with the same previous hash, as F-103 allows no gap |
| `PutNew` of the segment | the segment | a file has the pending object id: the record becomes "published"; the next sequence number is one more |
| step 4, before the caller updates its base | the segment, merged at the next refresh | M3's row 17 adopts the committed version as base with no second commit (R7-13), helped by `Snapshot.SealedByThisDevice` |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. A row is added: after a failed attempt (`ErrContentChanged`, provider full, a read error), its packs stay unreferenced; a retry in the same session reuses them, so it writes only the chunks that differ; a crash between attempts loses the map, and that attempt's packs are wasted once. Residual: each failed attempt still leaves its changed chunks plus up to one pack read after the change, and the vault only grows until M8.)*

An abandoned segment's hash stays among the own segments because a power cut could, in a narrow case, let the sync client upload a file whose rename the disk then lost [judgement]. If it ever arrives, it is recognised as this device's and starts no fork. Its records then repeat the re-sealed commit's, and equal content at an equal placement forms one group (3.3 step 6), so no conflict appears.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-23. The sentence "Its records then repeat the re-sealed commit's ... so no conflict appears" does not hold: a later commit has new written times and, for new files, new node ids. If such an abandoned segment ever arrives, a new file in it can show twice, once with a collision suffix. Nothing is lost.)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/caps-reached-in-long-legitimate-use. Under "provider full" one Commit every 10 minutes tries again (M2-D67), and each try that fails at the segment's `PutNew` leaves one more abandoned line at the same sequence number (M2R-23). An own shard would then reach its cap of 65,536 lines (`internal/state/codec.go`) in about 455 days, and the device could never again commit under its tag. So the engine keeps at most the 16 most recent abandoned lines per sequence number and drops older ones [judgement]: the power-cut case above needs only the tries just before the cut. The engine enforces this budget (slices 4 to 6), so state's cap stays a backstop that a correct engine never reaches. Residual [judgement]: an abandoned segment older than the 16 kept at its number, if it still arrives, is not known as own, so it starts a fresh tag (4.8); nothing is lost.)*

### 4.10 `raise-min-writer` and minWriter

- `OpRaiseMinWriter` writes a `raise-min-writer` record at most at this build's level (F-184). In format 0 the only level is 1, so the record changes nothing; M2 builds it so the commit path covers every defined kind [judgement].
- The **effective minWriter** (F-189) is the larger of the highest `minWriter` among the device's authenticated, not superseded key files of its vault and `MaxRaiseLevel` of the snapshot. Records of refused segments never count (F-185). Above this build's level, Commit returns `StopNeedsNewerWriter` and reading continues.
- No vault this build can make has a `minWriter` above 1 (`KeyFileSpec` has no such field, M1 code), so M2 adds `format.TestOnlyEncodeKeyFileWithMinWriter` for the test of F-189's read-only branch (M2-D37). A merged `raise-min-writer` above the build level cannot exist in a segment this build accepts (F-184, F-101 and F-028 together), so that half of the rule is tested on the pure function that takes the maximum.

## 5. The read path

### 5.1 The API

```go
package engine

type Options struct {
	StateRoot string       // required: the folder that holds this device's state; M4 passes one that plainout's guard approved
	Floor     seal.Floor   // seal.ProductionFloor() outside tests (D2)
	Source    *seal.Source // seal.SystemSource() outside tests
	Clock     Clock        // the engine's only source of time (design 9: "injectable clock")
	Label     string       // this device's label (F-107)
	Chunking  ChunkParams  // DefaultChunkParams()
	Limits    Limits       // floor 5 s, full listing 10 min, grace 24 h, orphan hold 1 h
}

// Clock gives the time and the floor's timer, so tests and the simulator can
// drive both with a fake clock (4.6, TestCommitFloor).
type Clock interface {
	Now() time.Time                         // wall time, with a monotonic reading outside tests
	After(d time.Duration) <-chan time.Time // fires once d has passed on this clock
}

var (
	ErrStaleKey   = errors.New("engine: this saved key or old password does not open the vault's current key; unlock with the newest password")
	ErrNotEmpty   = errors.New("engine: keys/ already holds key files; join this vault instead") // F-084
	ErrReadBack   = errors.New("engine: confirm two groups of the recovery key before the vault is made")
	ErrLayout     = errors.New("engine: the vault folder's keys/, packs/ or log/ is not an exact, real folder") // proposed F-198
	ErrOtherBuild = errors.New("This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.") // F-164
)

// Unlocker carries exactly one of Password, RecoveryKey and VaultKey.
type Unlocker struct {
	Password    []byte
	RecoveryKey *format.RecoveryKey
	VaultKey    *seal.Key // from the keychain, with KeyID and VaultID set
	KeyID       [16]byte
	VaultID     [16]byte // the vault the caller expects; zero when joining
}

// NewVault draws a new vault's id, its first key and key id, and a recovery
// key, and writes nothing (design 8.1). Setup shows RecoveryKeyText and asks
// for two groups of it back.
func NewVault(o Options) (*VaultDraft, error)

func (d *VaultDraft) RecoveryKeyText() string                  // format.FormatRecoveryKey
func (d *VaultDraft) ConfirmGroup(group int, typed string) bool // format.RecoveryGroupMatches; remembers a match

// Create writes the first key file into an empty keys/ folder (F-084, F-054)
// and opens the vault. M4's setup measures the Argon2id numbers on the
// creating device (design 6.2). Create refuses with ErrReadBack, writing
// nothing, until two different groups were confirmed.
func (d *VaultDraft) Create(ctx context.Context, s store.Store, password []byte, argon seal.ArgonParams) (*Vault, error)
func (d *VaultDraft) Wipe() // wipes the drawn keys; Create calls it too

// Entry is what Read needs about one version (5.7).
type Entry struct {
	Version       format.VersionID
	Size          uint64
	KeyID         [16]byte
	ContentHome   wire.ObjectID     // the segment whose inline table the 0x02 entries name
	Chunks        []format.ChunkRef // nil when the snapshot does not hold them
	ContentRecord tree.Home         // the put whose chunk list the version uses, found through moves (3.3 step 3)
}

// RefusedVersion is what plan rows 24 to 27 need about one refused version (7.5).
// M3 commits an own refused delete, discard or raise-min-writer again with
// an ordinary Op built from these fields; it never parses record bytes.
type RefusedVersion struct {
	Node   format.NodeID
	Kind   format.RecordKind
	Base   []format.VersionID // a delete's or put's base; for R7-12, a discard's "base" is its Target
	Target format.VersionID   // a discard's target
	Level  uint16             // a raise-min-writer's level
	Own    bool               // sealed by this device (R7-1)
	KeyID  [16]byte           // the key that sealed it
	Chunks []format.ChunkRef  // for a put this device did not seal; nil when unknown (7.5)
}

// KeychainItem is the current vault key, for M4 to store under an account
// named by the vault id (design 5.3). During an unresolved key fork it is the
// key of F-085's winner. The caller hands Key to the keychain and then wipes
// it; the engine cannot wipe the caller's copy.
type KeychainItem struct {
	VaultID [16]byte
	KeyID   [16]byte
	Key     seal.Key
}

// Open authenticates a key file with u, loads local state and the cache,
// refreshes, and checks the sentinel (5.2). A half-delivered folder gives an
// error of class wire.Waiting, never a format error (design 5.6, J3).
func Open(ctx context.Context, s store.Store, u Unlocker, o Options) (*Vault, error)

func (v *Vault) Refresh(ctx context.Context) (changed bool, err error) // 5.3; writes local state, never the vault folder
func (v *Vault) Snapshot() *Snapshot                                  // the newest snapshot; never blocks
func (v *Vault) Read(ctx context.Context, e Entry) (io.ReaderAt, int64, error) // 5.7
func (v *Vault) Content(ctx context.Context, ver format.VersionID) (keyID [16]byte, chunks []format.ChunkRef, err error)
func (v *Vault) MatchContent(ctx context.Context, keyID [16]byte, chunks []format.ChunkRef, r io.Reader) (bool, error)
func (v *Vault) ReadRefused(ctx context.Context, ver format.VersionID) (io.ReaderAt, int64, error) // 7.5
func (v *Vault) Unlock(ctx context.Context, u Unlocker) error           // 7.7
func (v *Vault) PlanAcceptFolder(ctx context.Context) (AcceptPlan, error) // 7.7
func (v *Vault) AcceptFolder(ctx context.Context, u Unlocker, p AcceptPlan) (AcceptResult, error)
func (v *Vault) Acknowledge(segment wire.ObjectID) error                // the refused-changes line (R7-15)
func (v *Vault) Status() Status                                         // 5.8
func (v *Vault) KeyForKeychain() KeychainItem                           // for M4 to store after an unlock
func (v *Vault) Close() error

// Snapshot is the engine's immutable view: the tree, plus the facts the
// engine knew when it was made.
type Snapshot struct {
	*tree.Snapshot
	// unexported: refused facts, own segments, report-only, key ids
}

func (s *Snapshot) Refused(v format.VersionID) (RefusedVersion, bool) // R7-22 facts (7.5)
func (s *Snapshot) SealedByThisDevice(v format.VersionID) bool          // R7-13, row 24
func (s *Snapshot) ReportOnly() bool
func (s *Snapshot) Entry(v format.VersionID) (Entry, bool)               // what Read needs
```

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. `Vault` gains two methods: `PendingAccepted`, which returns the stored AcceptResult list after a restart, and `AckAccepted`, with which the caller confirms each entry it has handled (7.7).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-34. `Snapshot` gains `RefusedOwn() []RefusedVersion`, listing this device's own refused `delete`, `discard` and `raise-min-writer` records, and `RefusedVersion` gains a `Version` field, so M3 can find records it holds no id for (row 24, R7-12; SC-43 (n)).)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/refused-put-bases-unknown-unrepresentable. `RefusedVersion` gains `BaseKnown bool`, false when the version's bases are unknown (7.5), so an empty `Base` on a `put` means a first put only when `BaseKnown` is true. `refused` in `internal/state` keeps the same flag.)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-2 and L-8 and condition LR-13. `Snapshot.Entry`, `Snapshot.SealedByThisDevice` and `Vault.Content` take the node and return an error, since a version is found through its node and may be read from the history file: `Entry(n, v) (Entry, bool, error)`, `SealedByThisDevice(n, v) (bool, error)` and `Content(ctx, n, ver)` (layout 3.3 and 3.4). In `Entry`, read "nil only while the content is waiting" for "nil when the snapshot does not hold them": the history file keeps every put's chunk list (L-8, 5.7). By LR-13, in the option its review recommends, a rebuild during a session first unpublishes: `Snapshot` then reports that the vault is rebuilding, and `Read` waits (layout section 5).)*

`MatchContent` splits r at the plain lengths of `chunks`, computes each piece's chunk id under `keyID`, and reports whether every id and length matches, with nothing left over. M3 uses it for design 7.2.1's "M matches B" and for R7-8's "M matches Q", so a mirror file is compared with a version at that version's own chunk boundaries, whatever chunk sizes its writer used (F-158, M2-D29).

Creating a vault takes two calls because design 8.1 asks for "the typed read-back of two recovery groups before anything is written": `NewVault` draws everything and writes nothing, and `Create` writes the key file only after two groups were read back (M2-D59). The recovery key exists only inside the draft, which `Create` and `Wipe` wipe; setup never holds a second copy except the text it shows.

Every method of `Vault` except `Snapshot`, `Read`, `Content`, `MatchContent`, `ReadRefused`, `Status` and `KeyForKeychain` takes the gate. Those never do: they read immutable values, and `Read`, `Content` and `ReadRefused` use an immutable copy of the keys the device holds.

### 5.2 Open

1. List the vault folder's own entries, then `keys/` (decision 26's exact folder, section 10). An entry that differs from `keys`, `packs` or `log` only in letter case, or a link in the place of one, gives `ErrLayout` naming it (proposed F-198); no `keys/` at all is "waiting" (step 9). Read each key file, at most its cap plus one byte (F-007, F-086); check a correctly named file's bytes against its name (F-015, F-018); parse it with `format.ParseKeyFile` and the floor (F-074 steps 1 to 3). A file that is not delivered cannot be unlocked yet, but it still counts for the merge hold and the older-vault check (7.1, 7.6).
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-31. `ErrLayout` is given only when no real folder named exactly `keys`, `packs` or `log` exists and a case variant or a link stands where it would be. A case variant beside the exact folder is ignored (F-011) and listed by `doctor`, as proposed F-198 says, so a stray `Keys/` on a disk that tells letter case apart stops neither reading nor writing.)*
   *(Note beside the original, 2026-12-09, by the main Claude session: slice 1. The engine learns this from `store.LayoutChecker.CheckLayout` (2.1), which reads the vault folder's entries without writing; `List` of a kind whose folder is stood in for lists nothing, so it cannot tell the engine why. An entry of exactly one of the three names that is not a folder, such as a file named `log`, also gives `ErrLayout`.)*
   *(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding notes/f198-non-folder-errlayout. In the M2R-31 note above, read "a case variant, a link, or an entry of the exact name that is not a folder (a file, a named pipe, a device)" for "a case variant or a link": such an entry also gives `ErrLayout`, as the slice-1 note above says, and the specification's F-198 now names it.)*
2. **Another build (F-164).** When every key file considered has a format minor other than this build's level (F-027) and local state records no key file of the expected vault that this device authenticated, Open returns `ErrOtherBuild`, whose text is F-164's message. A device that did authenticate one before goes on to step 4, which tries its stored copies, and F-165 then stops its writes (M2-D66).
3. Choose the vault and open its state. With `VaultID` set, keep only that vault's key files (F-171). When joining (no `VaultID`), group the files by their header vault id and try the unlocker on each group, the group with the highest `fileGen` first, within F-077's caps in total [judgement]. A recovery key picks its vault by fingerprint first (F-146). Then open local state for that vault id (section 6); a new vault id starts empty and records it (F-171).
4. Authenticate: a raw vault key opens the files of its key id (`UnlockWithVaultKey`, F-079); a password uses `UnlockWithPassword` (F-077); a recovery key `UnlockWithRecoveryKey`. Then, against what local state records:
   - When nothing present opens, the unlocker is tried on this device's stored copies of its current keys' key files that are no longer in the folder as files this build can read (`keyfiles`, 6.2). If one opens, the vault opens read-only in the state "an older vault is being served" (7.1). The copy only lets the device recognise its own key; it never makes a new key current, and `PlanAcceptFolder` then offers to write the file back (7.7).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-33. When the copy is of a key file that is listed but not delivered, the vault opens in the state 7.1 gives that file: waiting, with writes going on, for 24 hours from first sight, and "an older vault is being served" only after that, or once the file is gone from the listing.)*
   - A raw key that opens nothing, and an unlocker of any kind that opens only files of a key local state records as superseded, are refused with `ErrStaleKey`. For a raw key this is the stale keychain item of design 5.6 step 3, and M4 asks for the password; for a password or recovery key it is an old one. So a device never goes back to an older key because someone typed an old password (M2-D68). A password or recovery key that opens nothing gets F-078's one refusal, `format.ErrUnlock`.
5. Process every key file as a refresh does (7.1, 7.2): anchors, current and retired keys, Locked, the hold, the older-vault check.
6. Load the merged-tree cache if its key matches (6.2); otherwise rebuild the tree from the merged segments.
7. Make a full listing of `log/` and `packs/` and refresh (5.3), which ends with the sentinel check (5.6) and the presence check of packs (5.7).
8. Return the open vault, read-only if any state of 4.2 stops writes.
9. No key file at all, or only files not yet delivered: Open returns an error of class `wire.Waiting` (design 5.6, "A half-delivered folder ... is 'waiting', never an error").

### 5.3 Refresh

Refresh takes the gate and runs these steps in this order. It writes local state and never the vault folder (design 5.2 says "never writes"; this reads it as "never writes the vault folder").

*(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review [judgement]. Before step 1 reads any listing, each refresh asks `store.LayoutChecker` (2.1, 5.2 step 1), so a layout broken during a session, such as a link or a file that comes to stand where `log/` was, stops writes with `StopLayout` (4.2) and says why, instead of being read as missing files, which would make planning report-only (5.6) for the wrong reason.)*

1. **`keys/` first (R7-4, proposed F-212).** List `keys/` in full; it is small. Read every file that is new or whose size or modification time changed. Then section 7.1 and 7.2: authenticate, record, find current and retired keys and counting runs, set Locked, start or end the merge hold (a newer key file still arriving starts it too, 7.6), check for an older vault, and compute the key-file half of the effective minWriter. `anchors`, which holds the hold record, is persisted before step 2 (6.3).
2. **List segments and packs.** Only the shard folders of `log/` and `packs/` whose modification time changed since the last listing, and every shard of both every 10 minutes and at Open (design 6.6; 5.4).
3. **Identify new candidates** (5.4): read, check against the name, read misnamed files by content, merge duplicates.
4. **Classify each delivered segment** (5.5 and 7.3): waiting for its key, held by the merge hold, newer-format, not authentic, accepted, waiting under a retired key, or refused.
5. **Judge again** every segment under a retired key whenever step 1 changed the keys, the retirements, the counting runs or the waiting condition of R7-18, or step 4 found a missing predecessor (proposed F-219). A merged segment that is now refused records its facts first (7.5) and then leaves the seen set and the tree without counting as missing.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. Read: "A merged segment that is now refused, or now waiting (a run gap or R7-18's condition), records its facts first (7.5, marked refused or waiting), and then leaves the seen set and the tree without counting as missing. Its chain fields stay in `refused`, so walks continue through it (7.3).")*
6. **Admitted segments only** (F-185): check the newer-format rule (F-036), the fork rule (4.8) and withholding (5.6).
7. **Merge** the records of newly accepted segments, remove those of newly refused ones, with the refused-version map and the release set (5.3.1).
8. **Sentinel** (5.6): missing or changed seen segments, or another vault id, make planning report-only. Then the presence check of the packs and segments that kept heads name (5.7).
9. **Persist and publish.** Refused facts first, then the seen set, the own-segment record and the timers (6.3). Only then is the new snapshot published, so a planner never acts on a view that state does not remember. Return `changed`.

**5.3.1 The orphan clock.** The tree reports orphan roots; the engine keeps the time it first saw each one (with its missing parent id) and the time of the last full listing. A root is released once at least 1 hour has passed since it was first seen and a full listing has run after that time (design 6.5: "until the next full listing and at least 1 hour [judgement]"). A parent that never arrives is listed by `doctor` after the 24-hour grace [judgement].

### 5.4 Listing, delivery, retries and the 24-hour report

- **Shard times.** `store.Store` gives no folder time today (M1 code: `Item` has `Name` and `Size`). M2 adds an optional interface, `store.ShardTimer` with `ShardTimes(ctx, kind) (map[string]time.Time, error)`, which `store.Folder` implements with one `Lstat` per shard folder. A store without it gets a full listing each refresh. The 10-minute full listing stays, because some network and FUSE file systems may not update a folder's time [recall]. [measured] 256 shard `Lstat` calls took 0.3 ms.
- **A change signal per file.** M2 adds `ModTime` to `store.Item`; `store.Folder` already calls `Info()` for the size. A file is read again when its name is new, or its size or modification time changed.
- **Not delivered (F-018, F-188).** A correctly named file whose bytes do not hash to its name, or that is empty or short, is retried, never an error. The engine records the time it first saw it. Back-off [judgement]: retried at each refresh while its size or time keeps changing; otherwise after 1, 2, 4 and so on minutes, up to the 10-minute full listing. After 24 hours since it was first seen, `Status` reports it. The record is cleared when the file hashes or its name disappears. Offline `doctor`, which keeps no such time, still lists every such file at once, as F-018 says (M2-D44).
- **Misnamed files (F-019, F-162).** A file whose name does not fit its pattern is read by content and used as if correctly named. The engine remembers an identification by (name, size, modification time), so an unchanged copy is not read again. It remembers a refusal only by object id, and reads every refused misnamed file again at each full listing, whatever its size and time. So a copy whose bytes change, even at the same size and time, is read again within 10 minutes, and a refusal is never kept by name (M2-D45). Misnamed files are few, so this costs little [judgement].
- **Duplicates (F-021).** Files with one object id are one object. The engine reads one of them; the seen set records the name it used, and any other copy keeps the segment present.
- **Read errors.** A file that cannot be opened or read now (an online-only placeholder, a sharing violation) is "not ready", never corruption (design 7.3), and is treated like a file not delivered.

**5.4.1 What is read, and when, and how it is checked.**

| When | What is read | Checks |
|---|---|---|
| Open | every key file; local state; the cache; a full listing of `log/` and `packs/`; every segment merged since the cache was written | each file against its cap and name (F-007, F-018, F-161); key files by F-074 and their `keycheck` (F-073); the cache by its key and hash (6.2) |
| Each refresh | the whole `keys/` listing; key files that are new or changed; the `log/` and `packs/` shards whose time changed, every shard every 10 minutes (packs only listed, 5.7); new or changed segment files; files not delivered whose back-off has run out; refused misnamed files, at each full listing | as at Open; each segment authenticated and decoded whole (F-116), inline chunk ids recomputed (F-111); packs by name and size only |
| A commit | the shards of the packs and segments it reuses, by listing; a pack or segment not verified in the last 10 minutes, whole (4.4) | F-096 and F-114, with the 10-minute rule of 4.4 |
| `Read` | a pack's 42-byte header once per session; each needed frame by range; a segment for its inline chunks | each frame authenticated with its chunk id and the id recomputed (F-094, F-095); a segment checked against its name and opened whole |
| `Content` of a version that is not a head | the segment of the `put` it uses, to read that record's chunk list | as for any segment |
| `ReadRefused` | as `Read`, under the refused version's own key, with the chunk list kept in `refused` (7.5) | as for `Read` |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. In the row "A commit", read "a pack or segment not yet checked in this commit, whole" for "a pack or segment not verified in the last 10 minutes, whole", and "F-096 and F-114, once per commit" for its checks.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-17. In the row `ReadRefused`, read "with the chunk list and inline table of the refused segment itself, while it is present" for "with the chunk list kept in `refused`".)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-6 and L-8. In the row "`Content` of a version that is not a head", read "the put's row in the history file in the state folder, checked by its frame's CRC-32C and the block decoder (layout 2.4)" for "the segment of the `put` it uses, to read that record's chunk list": the history file keeps every put's chunk list (5.7). At Open the engine also opens the history file and cuts it back to the length the cache records (6.1).)*

Nothing in the vault folder is trusted before it is checked: names carry no meaning (design 6.1 principle 2), and every sealed value is authenticated over the exact bytes read (principle 5).

### 5.5 Classifying a segment

Before decryption, `format.ParseSegment` gives the header (F-161). Then, in order:

1. A header of another format minor, or a `minReader` above this build's level, refuses the file (F-028, F-030). `doctor` lists it, and `Status` counts it on a warn-only line, "N files in the vault folder need a newer CloudCrypt" [judgement]. That line is not the state "This device needs a newer CloudCrypt", which stops writes (design 7.5). Writes continue [judgement]: such a file cannot be tied to a key or judged by the acceptance filter; F-028 and F-030 refuse it per file and name no stop (design 6.8 refuses a file whose `minReader` is too high, and its vault-wide refusal of another minor became F-028's per-file refusal and F-164); and old writers are stopped by `minWriter` and `raise-min-writer` instead (F-189). Stopping writes for it would let anyone who can add a file to `log/` stop every device with no way out, since only key files can be set aside (M2-D51).
2. A key id the device does not hold: **waiting for its key** (F-187), until a key file that holds it is unlocked. After 24 hours `Status` reports it [judgement].
3. A key the device holds: the engine opens the segment with `format.OpenSegmentChain` (5.5.1). Not authentic: not merged; `doctor` lists it; tried again whenever the keys the device holds change [judgement].
4. Under a current key: **admitted**, unless the merge hold applies (7.6).
5. Under a retired key: the acceptance filter (7.3).

**5.5.1 The authenticated body fields of a newer-format segment.** `format.OpenSegment` returns nothing when a record or field has an unknown must-understand bit (M1 code). Yet the acceptance filter needs the device tag, sequence number and previous-segment hash of every segment under a retired key, including such a one inside a run, and F-185 says the filter runs before F-036. M2 adds `format.OpenSegmentChain(file []byte, vaultKey *seal.Key) (*Segment, bool, error)`. It authenticates and decodes the whole segment as `OpenSegment` does. When the only refusal is `ErrMustUnderstand`, it returns the segment with its body fields from the writer level to the seen list, no records and no inline table, and `held` set to true. Any other refusal returns nothing, as before. Proposed F-234 says a reader may use those fields for the acceptance filter, the fork rule and the withholding check, and merges none of the records (M2-D31; it needs a note beside F-008 and F-036).

### 5.6 The seen set, the sentinel and report-only

- **The seen set** holds, for each merged segment: object id, full SHA-256, size, the name the engine read it under, device tag, sequence number, previous-segment hash and key id (6.2). It is keyed by object id, not by name, so a merged segment that a sync client renames to a conflict-copy name is still present (design 6.1 principle 2, F-019; M2-D17). The full hash serves the acceptance walk and the fork rule.
- **Checked at Open and at every refresh (proposed F-222).** For each seen segment:
  - present: a file at its correct name or at the recorded other name has the recorded size, or a newly identified file has its object id;
  - missing: no considered file has its object id. **Report-only at once**;
  - present but not delivered (its size changed and its bytes no longer hash to its name): waiting, as F-018 says, for 24 hours, then report-only [judgement]. Online-only placeholders of OneDrive or iCloud (design 7.3) [recall] then do not stop a vault, while a file that stays wrong is still caught (M2-D18).
    *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-19. This 24-hour grace loosens Condition 1's sentinel and SC-17's expected result, which `CONTRIBUTING.md` reserves to the owner; it is owner question 5 (13.2).)*
    *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-27. This claim rests on the specification's open decision 24: if Go reports OneDrive's placeholders as irregular files [recall, unchecked], F-017 does not consider them, so an evicted seen segment counts as missing, report-only at once, and accepting the folder would drop its versions.)*
  - A file that keeps its size and modification time while its bytes change is not detected by listing. It is caught when it is next read; re-hashing 100,000 segments at every refresh would not fit the budgets [judgement; a residual].
- **The vault id.** If the folder's key files authenticate only under another vault id than the recorded one, planning is report-only.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-26. This rule cannot fire: the device ignores other vaults' key files for unlocking (F-171), so it never authenticates them. "Another vault" is judged instead by the unverified header vault ids of the key files present: when none carries the recorded id and at least one carries another, `Status` says the folder holds a different vault, and planning is report-only.)*
- **Report-only** stops vault writes (Commit returns `StopReportOnly`) and, in M3, mirror writes. `Status` lists what changed: each missing or changed segment's device tag and sequence number. It ends by itself when every seen segment is present again (design 7.2: "While any previously seen segment is missing"), or when the person accepts the folder (7.7) [judgement].
- **Refused segments are not in the seen set**, so their disappearance changes nothing (design 8.5, R7-21).
- **Withholding (proposed F-233).** For each tag, the engine keeps, in `seen/tags` (6.2), the highest sequence number that the seen lists of merged segments name. If no delivered segment of that tag reaches it, whether merged, waiting or refused, the missing ones are "waiting for the provider", with a first-seen time in `timers`, reported after 24 hours. This is warn-only, never report-only, since this device never saw them (design 6.6, C7; M2-D33). Refused segments' seen lists never count (F-185). `TestWithholdingWarnOnly` tests it (11.6).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-45. A refused segment counts as delivered for withholding only when this device merged it before it was refused, or when a merged segment of the same tag names its SHA-256 as its previous hash. Otherwise it does not count, so a holder of a retired key cannot silence the warning for a tag with one refused segment at a high sequence number. Residual [judgement]: a tag whose last segment was refused and never merged here may warn falsely.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding spec/f233-held-segments-not-delivered. A segment held under F-036 (5.5.1) or by the merge hold (7.6) also counts as delivered for withholding: it is in the folder, authenticated, and its tag and sequence number are known; read "whether merged, waiting, held or refused" for "whether merged, waiting or refused". The specification's F-233 now says so.)*

### 5.7 Read

`Read(ctx, e)` returns an `io.ReaderAt` over the version's content and its size. `Entry` comes from `Snapshot.Entry` and carries the version id, size, key id, content home and the chunk list, or, when the snapshot does not hold the list (a version that is not a head, 3.3 step 10), the `put` record to read it from, found through moves (`ContentRecord`). `ReadAt` maps an offset to chunks by plain lengths and reads only the chunks it needs (design 5.2).

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-8. The history file keeps every put's chunk list, so `Entry` and `Content` of a version that is not a head read that list from the local file, one block for a recent version, not from the put's segment in the vault folder (layout 3.2). `Entry.Chunks` is then nil only while the content is waiting (5.1), and a head that comes back after a removal has its list at once. Reading the chunks themselves is unchanged.)*

- **Location 0x01, in a pack.** The engine reads the pack's 42-byte header once with `GetRange(0, 42)` and the new `format.ReadObjectHeader` (M1 has only an unexported decoder), and keeps it for the session. A key id it does not hold: waiting (F-187). Then `GetRange(offset, sealed length)` and `format.OpenPackFrame`, which authenticates the frame with its chunk id and recomputes the id (F-094, F-095).
  *(Note beside the original, 2026-12-09, by the main Claude session: slice 1. Read `format.ReadPackHeader` for `format.ReadObjectHeader` (2.1).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding code/readpackheader-short-input-class. Reading the header by range, the engine has not checked the pack against its name, so any refusal of that header from a correctly named pack is "not delivered", never damage (F-020, F-163), whatever class `format.ReadPackHeader` gives it, not only an end of input: a zero-filled file still arriving fails on its magic. The engine classes it so. As for a frame below, it then reads the whole pack once and checks its hash, and only a pack that hashes to its name takes the header's own class [judgement].)*
  - A missing pack: **waiting for data** (design 6.6, F-023).
  - A short read or a frame that fails (`store.ErrNotDelivered`, `wire.ErrEndOfInput`, not authentic) from a pack not yet checked against its name: **not delivered** (F-163). On such a failure the engine reads the whole pack once and checks its hash [judgement]. If the pack does hash to its name, the failure refuses that chunk only (F-095): the content of the versions that name it is unreadable.
- **Location 0x02, inline in the content home.** The engine reads that segment (checked against its name, opened under its key) and serves the chunk with `Segment.InlineData`. Recently opened inline tables are kept in a small cache, at most 8 MiB [judgement], counted in the memory budget (3.7).
- **Location 0x03, inline in another segment (F-176).** Waiting while that segment is missing, not delivered or newer-format. A segment refused by F-008, or an inline table without the chunk, or an id that does not match, refuses the chunk. A segment that the acceptance filter refused still supplies the bytes (proposed F-235). F-176's first sentence admits it, since it is present, hashes to its id, and authenticated and decoded fully; the "refused" of its second sentence reads as F-008's refusal by a decoder, which defines the word for the whole specification. And nothing is loosened: the accepted record names both the segment by its object id and the chunk by its id, which binds the content under the key (F-045), so nothing a refused segment holds can change what the accepted record reads. Without this, a legitimate file whose chunk sat in a segment the replacing device had not merged would become unreadable (M2-D30; a proposed note beside F-176 makes the reading explicit).
- **Errors keep their class** (`wire.Waiting`, `wire.NotDelivered`, or `format.ErrChunkIDMismatch` for a refused chunk), so the mirror shows "waiting for the provider" and retries (design 7.3).
- **Missing data over time (Condition 15(f)).** A pack must not be found missing only when something reads it: a file no device reads again would never be healed, and the mirrors could become its last copy unseen. So at every full listing, and whenever a `packs/` shard's time changes, the engine checks every pack that a kept head's chunk names (the chunk index, 3.4) against the listing: present, and at least as long as the end of the last frame its entries name. It checks the same for every segment that a kept head's location-0x03 entry names. A pack or segment that is missing or too short gets a first-seen time in `timers`, as does a chunk that `Read` finds missing. After the 24-hour grace, `Status` lists the versions whose content it holds, so M3 can heal them from the mirror (SC-41) and say "N files exist only on this device" (design 6.6). A pack that comes back clears its time. A pack replaced by other bytes of the same size is found only when it is read, the residual of 5.6 (M2-D58).
- **Refused content.** `ReadRefused` reads a refused version's content, by version id, under the key that sealed it, from the chunk list `refused` keeps (7.5). It serves M4's `doctor`, which writes a refused change out through `plainout` after a typed confirmation (design 8.5 correction, R7-14, R7-17).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-17. `ReadRefused` reads the put's full chunk list, with locations, and its inline table from the refused segment itself, which CloudCrypt never deletes, opened under the retired key, while that segment is present; once it has left the folder, `ReadRefused` answers "gone". The chunk list `refused` keeps (chunk id and plain length only, and none for own puts) is enough for `MatchContent` but not to find a frame.)*

### 5.8 Status facts

`Status()` returns counts, reason codes, ids and times; never a file name (design 5.1 keeps names off `status.json`). M4 turns them into the messages of design 7.5.

| Fact | Holds |
|---|---|
| `Locked` | each Locked reason (new key, weaker settings, other build) with the key file's object id |
| `Hold` | since when, its triggers (each key file's object id, and whether it is still in the folder), how many segments it holds |
| `ReportOnly` | each missing or changed seen segment (tag, sequence number), or the vault-id mismatch |
| `OlderVault` | the recorded marks and what the folder shows; whether the newest key file of a current key has left the folder, so accepting would write it back (7.7) |
| `NeedsNewer` | effective minWriter, newer-format segment, local state schema: the states that stop writes |
| `NewerFiles` | a count of files refused by F-028 or F-030; warn-only (5.5) |
| `WriteStops` | create-only writes unsupported; the layout refused (proposed F-198); provider full, with the time of the failed write |
| `Refused` | each refused segment's label and time as written (they may be false), whether this device sealed it, whether acknowledged |
| `Waiting` | not delivered (key files included), waiting for a key, waiting runs, withheld, data missing (packs or segments that kept heads name, missing or short, 5.7): each with a count and the oldest first-seen time, and how many are past 24 hours |
| `SetAside` | each set-aside key file's object id and date |
| `Conflicts` | how many file nodes have conflict heads |
| `Merged` | true when no segment is waiting or not delivered, for `lastGoodSync` (design 5.1) |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-21. A hold whose open triggers are all not yet delivered has its own reason in `Locked` and `Hold`, waiting for a new key file to arrive, which asks for no password; M4 may hold its notice for a grace period [judgement].)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-28. `Status` gains a warn-only fact, which the person can acknowledge: folder nodes whose placement lost to a later move (design 7.1 calls these conflicts).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-30. `Waiting` adds: segments waiting under a retired key because of an unreadable key file of the current generation (R7-18), with that file's object id and a first-seen time in `timers`, reported after 24 hours with `doctor --accept-folder` as the next step, which sets the file aside (7.7 step 3).)*

## 6. Device-local state (`internal/state`, the anchor half)

### 6.1 Layout, format and write discipline

- **One folder per vault**, keyed by the vault id, never by the vault folder's path (design 6.3): `<state root>/vaults/<vault id in hex>/`, folder mode 0700, files 0600. Removing a vault (J8, M4) removes this folder.
- **The state root** is an explicit `Options.StateRoot`. M4 passes the per-machine, non-roaming folder of design 8.6, which `plainout`'s placement guard (M3) has approved; tests always pass a temporary folder, so no test reaches real app data (design 11.5) (M2-D49).
- **Plaintext.** The merged-tree cache holds file names, so it is plaintext-bearing in design 8.6's sense. `internal/state` sits below `plainout` in the import order and cannot call it, so state files are written with `platform.WriteFileAtomic` inside a folder whose placement `plainout` checked. This departs from 8.6's "written only through `plainout`"; a note beside 8.6 adds the cache and the refused facts to its list of name-holding files (M2-D20).
- **Each file** begins with the 4 bytes `CCST`, a u16 schema version (1 in M2), a u8 file kind, a u8 that is 0, and a u64 body length; then the body; then the SHA-256 of everything before it [judgement]. Integers are big-endian. Every count and length is checked against the bytes left and a cap per file kind before anything is allocated. The decoder returns a typed error and never panics (design 11.2, fuzzed in 11.5).
- **Writes** are whole-file and atomic: temporary file, flush, rename, flush the folder (design 8.6; `platform.WriteFileAtomic`). The cache, which can be tens of megabytes, uses a streaming form M2 adds to `platform` (`WriteFileAtomicFunc`), so it is not held twice in memory. Stale temporary files in the state folder are removed at Open.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-39. "Tens of megabytes" understates it: by 3.7's own sizes the cache is roughly 90 MB or more at the year scale [judgement].)*
- **Two copies of each durable file** [judgement]. A durable file holds facts the vault folder cannot give back, such as retirements (R7-5) and which segments this device sealed (R7-1). So each is written twice, to `<name>` and then to `<name>.2`, each atomically. A load that finds one copy damaged uses the other and writes the damaged one again; only when both fail does the vault stop (M2-D56). Atomic writes already keep a crash from tearing a file; the second copy guards against a damaged disk block or a bad write. A rebuildable file has one copy.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-25. When both copies decode but differ (a crash between the two writes), `<name>` wins, since it is written first, and `<name>.2` is rewritten from it. A durable file missing in both copies is not always new: the state folder keeps a small manifest, itself in two copies and written first, of the durable files written so far, and a durable file the manifest names that is missing in both copies counts as damaged (`StopStateDamaged`), as does a missing manifest beside other durable files. A file never written yet (an unused shard, `accepted` before any acceptance) loads as empty. So retirements and the hold are never forgotten in silence.)*
- **Sharding.** The seen set is cut into 256 files by the first byte of the object id, and the own-segment record into files of 4,096 sequence numbers per tag, so a refresh rewrites only the few small files it changes (M2-D21). One file of 100,000 entries rewritten after every refresh would write gigabytes a day [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. Read "files of 256 sequence numbers per tag (at most about 31 KB)" for "files of 4,096 sequence numbers per tag"; the per-record facts live in write-once facts files (6.2).)*
- **A read-only open.** `state.OpenReadOnly` lets `doctor` (M4) read a vault's state without writing it, for example to name foreign key files (F-171) or list refused segments. Atomic renames give it a whole file each time [judgement].
- **Versions** (design 8.6). A file of a newer schema than this build knows is never written. The vault then opens read-only and report-only, and `Status` says "This device needs a newer CloudCrypt" (`StopStateNewer`). An older schema of a **rebuildable** file is discarded and rebuilt. An older schema of a **durable** file is migrated by code shipped in the same release; there is none in M2, since every file starts at version 1. A durable file whose two copies both cannot be decoded is never reset in silence: the vault stops (read-only, report-only, `StopStateDamaged`), and the way out is accepting the folder, which says what it rebuilds and what is lost (7.7) (M2-D19).
- **Times.** `internal/state` reads no clock. Every time it stores is a value the engine passes, taken from the engine's injected clock.

The package's API, so slice 3 can be reviewed before code (plain types only, since `state` imports none of `format`, `wire`, `seal`, `names` or `tree`):

```go
package state

// Open opens the state folder of one vault under root, creating it if
// absent, and removes stale temporary files (6.1).
func Open(root string, vaultID [16]byte) (*Dir, error)

// OpenReadOnly opens it for doctor (M4); every Save returns ErrReadOnly.
func OpenReadOnly(root string, vaultID [16]byte) (*Dir, error)

var (
	ErrNewer    = errors.New("state: a file was written by a newer CloudCrypt")      // StopStateNewer
	ErrDamaged  = errors.New("state: both copies of a durable file are damaged")      // StopStateDamaged
	ErrReadOnly = errors.New("state: opened read-only")
)

// Each file kind of 6.2 has a value type of plain fields and a Load and Save
// pair; Save writes both copies of a durable file (6.1). For example:
func (d *Dir) LoadAnchors() (*Anchors, error)
func (d *Dir) SaveAnchors(a *Anchors) error
// ... and the same pair for KeyFiles, SeenShard(b byte), SeenTags, OwnChain,
// OwnTag(tag [16]byte, n uint32), Refused and Timers. A missing file loads as
// empty; a damaged rebuildable file loads as empty and is rebuilt.

// The cache is an opaque blob that tree encodes; it is streamed both ways.
func (d *Dir) LoadCache(read func(io.Reader) error) error
func (d *Dir) SaveCache(write func(io.Writer) error) error
func (d *Dir) Close() error
```

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-25. "A missing file loads as empty" holds only for a durable file the manifest does not name (6.1); one it names is damaged.)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-6. `state` gains `Log`, an append-only file of framed blocks: each frame is a u32 length, one block and a CRC-32C (the Castagnoli checksum) of both, which finds damage, not tampering. A log begins with state's header, of a new file kind "log", and its 16-byte generation. It is the one state file not written whole: it is appended to, and within a session nothing in it is rewritten, cut, renamed or removed; it is rebuildable, so it has one copy. The API: `ErrLogDamaged`; `Dir.CreateLog(name, gen)`; `Dir.OpenLog(name, gen, n)`, which cuts the file back to `n` bytes, the length the cache records, and refuses a shorter file; `Dir.RemoveLogs(name, keep)`, at Open only; and `Log.Append` (one write, no flush), `Read` (checked, safe for concurrent use), `Scan`, `Len`, `Sync` and `Close`. `LoadCache` and `SaveCache` stay (layout 3.3 and 3.4, and its section 4 for Windows). Slice 3 builds it.)*

### 6.2 The items

For a durable file, "If lost" means both copies lost (6.1).

| File | Class | Holds | Written | If lost |
|---|---|---|---|---|
| `anchors` | durable | the vault id (F-171); one entry per authenticated key file: SHA-256, object id, `fileGen`, key id, key generation, `minWriter`, the key ids in its `history` block, its `cutoff` blocks' readings and body hashes, when first authenticated, whether the person accepted its file as gone (7.7); the key ids found superseded; the key ids recorded as retired (R7-5); the recorded marks; the set-aside list (SHA-256 or, for a file not delivered, the object id its name claims; reason; date); the hold record (its triggers, each by object id and SHA-256 when known, and its start time) | after a key file authenticates, before its key is used; at a set-aside; when the hold starts or ends | rebuilt by accepting the folder from the key files present and the copies in `keyfiles` (7.7); if both are lost, re-learned at the next unlock, trusting the first key file seen, so a rollback made meanwhile is not detected, retirements whose key files left the folder are forgotten, and set-aside files Lock again |
| `keyfiles` | durable | the exact bytes of every key file of the vault this device has authenticated, by object id (each at most 4 MiB, F-086; in practice a few KiB). They hold only the wrapped keys and sealed blocks that the vault folder carried, so they are no secret in 6.4's sense. | when a key file first authenticates, before its key is used | a current key's key file that left the folder can no longer be written back (7.7), and `anchors` can no longer be rebuilt from them |
| `seen/xx` (256) | durable | per merged segment: object id, SHA-256, size, name read, tag, sequence number, previous hash, key id | after a refresh that merged or removed segments, before its snapshot is published | rebuilt by the next merge; a segment lost meanwhile is not noticed |
| `seen/tags` | durable | per tag: the highest merged sequence number and its hash; the highest sequence number that merged segments' seen lists name (5.6) | with the `seen/xx` files it goes with | rebuilt from the merged segments; withholding goes unnoticed until then |
| `own/chain` and `own/<tag>-<n>` | durable | the current tag, next sequence number and previous hash; every segment this device sealed, under every tag it used: sequence number, SHA-256, object id, key id, state (pending, published, abandoned), and per record its version id, node id and kind, with the exact bytes of each `delete`, `discard` and `raise-min-writer` record (4.9) | pending before the segment's `PutNew`; published after it | a fresh tag before the next write; own refused segments are no longer known as own, so plan rows 25 and 26 apply to them instead of row 24; own versions that leave the folder can no longer be named (7.7) |
| `refused` | durable | per refused segment: object id, SHA-256, key id, tag, sequence number, previous hash, label and time as written, whether own, when refused, whether acknowledged; per refused version: version id, node id, kind, base ids, whether own, key id, chunk list (chunk id and plain length) of each `put` this device did not seal, and the exact bytes of this device's own refused `delete`, `discard` and `raise-min-writer` records | when a segment is refused, before it leaves the seen set and the tree | rebuilt for refused segments still in the folder; facts about vanished ones are lost |
| `timers` | rebuildable | first-seen times of files not delivered (key files included, 7.1), segments waiting for a key, waiting runs, withheld segments, packs and segments that kept heads name and that are missing or short (5.7), and orphan roots; the time of the last full listing; the identification of misnamed files | when a time is first set | every 24-hour clock starts again: reports come later, nothing is lost |
| `tree.cache` | rebuildable | the snapshot (`tree.Encode`) and its key: the merged segments' object ids, the SHA-256 of the retirements, counting runs, refused-version map and release set, `names.ProfileID`, `names.UnicodeTables()` and the tree's code version | after a merge, at most every 10 minutes, and at `Close` [judgement] | rebuilt from the merged segments |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. Each set-aside entry in `anchors` gains a flag, "absent when set aside" (7.6, 7.7 step 3).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-8. `seen/xx` also holds "gone" entries: the chain fields of segments that accepting the folder dropped (7.7 step 5), which continue walks and never count for the sentinel.)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/seen-entry-has-no-modtime. Each `seen/xx` entry also holds the segment file's modification time, 8 bytes per segment (`SeenEntry.ModTime`), so 5.4's change signal, a file whose size or modification time changed, survives a restart. Without it, 5.6's residual would widen after a restart from a file that keeps its size and modification time to one that keeps its size.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. Two new files. `facts/<xx>/<object id>`: write-once, one per segment, holding per record the version id, node id and kind; for other devices' segments one copy, written before the segment enters the seen set; for own segments two copies, written before the "pending" line (the same file as M2R-12). And `accepted`, durable: the AcceptResult list, kept until the caller confirms each entry (7.7). Disk use: about 48 bytes per record, some 24 to 58 MB a year at the design's scale [judgement].)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. The per-record facts of each own segment (version ids, node ids, kinds, and the exact bytes of `delete`, `discard` and `raise-min-writer` records) move to the write-once file `facts/<xx>/<object id>` (M2R-9). It is written in two copies before the "pending" line and never rewritten; a re-seal after `ErrNameTaken` writes one for its new object id. The `own/<tag>-<n>` shard keeps only per-segment lines (sequence number, SHA-256, object id, key id, state), about 120 bytes each. At Open, a facts file that no own line names, left by a crash, is ignored and kept until the next fresh tag [judgement].)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-14. Each recorded `cutoff` block in `anchors` gains a flag, "recorded during the hold", cleared when the hold ends (7.6).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-25. The `anchors` row's "if both are lost, re-learned at the next unlock" applies only when the whole state folder is lost; a missing `anchors` that the manifest names stops the vault, and accepting the folder rebuilds it (6.1).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-39. Written up to every 10 minutes while saves go on, a cache of that size makes gigabytes of writes a day [judgement], the cost M2-D21 rejects for the seen set. So the cache is written at `Close` and otherwise at most hourly, or once the segments merged since the last write pass a set count [judgement], since Open merges what came after; the cache may then lag behind the seen set by up to that interval after a crash.)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-6 and L-11 and conditions LR-2 and LR-10. A new rebuildable item, `tree.store-<generation>`, the history file: the rows of every version and discard the tree merged, one chain of blocks per node (L-6). It is written by appends between cache writes and never rewritten within a session; only a rebuild starts a new generation, and old generations are removed at the next Open. If it is lost, or shorter than the length the cache records, the tree is rebuilt (layout section 7, with LR-10 for a seen segment that has left the folder). Like the cache it holds plaintext names and chunk ids, so it joins the cache and the refused facts in M2-D20's list of name-holding files, and it is trusted as the cache is (6.4); it grows with history, to about 200 to 250 MB at 1.2 million versions [judgement]. The cache now holds the in-memory tables and the rows not yet spilled, about 58 to 69 MB [judgement: the sum of the terms in the layout's section 7, as its review's NOTE on file sizes found; L-11 says 64 to 71]. It is written after the history file is flushed, as L-11 says: after a refresh at most hourly, and at Close, each once enough segments were merged or a spill happened since the last write, and also after a rebuild, a removal or a change to the key's inputs (LR-10). Its key gains the history file's generation and length, and lists only segments the snapshot holds in full (LR-2). This refines the M2R-39 note above.)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/retired-key-holder-fills-capped-files. `anchors` and `keyfiles` gain an entry and a copy for every key file that authenticates, and a holder of a superseded key can write as many key files of that key as it likes. So the engine keeps, for each superseded key id, the entries and copies of at most its 16 newest key files, by `fileGen`, and drops older ones [judgement]. Supersession and retirements are recorded by key id, so dropping an older entry loses no decision; the current key's newest key file is always kept. The engine enforces this budget (slices 4 to 6), so state's caps (`internal/state/codec.go`) stay a backstop. Residual, not yet decided: the budget counts files, not bytes. 16 key files of F-086's 4 MiB already pass the 64 MiB cap of `keyfiles` [measured on slice 3's codec: a body of 67,108,932 bytes, where 15 such files fit], and the cap of `anchors` is sized for the readings of about 16 such files (codec.go), so key files of the largest size can still reach both caps [judgement for `anchors`].)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/retired-key-holder-fills-capped-files. `refused` is one file whose size other writers decide: a holder of a retired key can add segments that the filter refuses, and their facts are kept even when the person accepts the folder (7.7 step 6). So the engine records refused facts within a budget [judgement]: in full, chunk lists included, while the file stays under 32 MiB; past 32 MiB, a new refused `put` is recorded with its chunk list unknown (`ChunksKnown` false), and `MatchContent` then answers "unknown" for it (M2-D60); past 48 MiB, a new refused segment is recorded with its segment-level facts only and its versions marked unknown (`VersionsKnown` false), never dropped (F-218), and `Status` reports the overflow. The engine enforces this budget (slices 4 to 6), so state's cap of 64 MiB stays a backstop. Past the budget the device keeps less than F-218 lists, so the specification needs a matching note beside F-218. Residual, not yet decided: the budget bounds the bytes of each refused segment, not how many there are. State also caps `refused` at 65,536 segments (codec.go), and a flood of small refused segments reaches that count while the file holds about 13 MB [measured on slice 3's codec: 65,536 segment-level records with 64-byte labels take 12,845,108 bytes], before either threshold above.)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/caps-reached-in-long-legitimate-use. `accepted` can pass its cap of 2^22 versions (`internal/state/codec.go`) with no attacker: AcceptResult lists every version of every segment that left the view (M2R-9), the design expects up to 1.2 million versions in the first year (3.7, M2R-11), and in M2 nothing removes an entry, since M3 is the caller of `AckAccepted`. So past the cap the engine records the overflow per segment in `Accepted.Unknown`, "versions unknown", as for a damaged facts file (M2R-9's residual), instead of failing the acceptance [judgement]. The engine enforces this budget (slices 4 to 6), so state's cap stays a backstop. Residual [judgement]: the list of segments with versions unknown has its own cap of 2^20 segments (codec.go), more than ten years of the design's 100,000 segments a year (3.7).)*

**The cache at Open.** If the cache's key matches the current inputs except for segments merged since it was written, the engine loads it and merges only those. A different release set does not force a rebuild: the cache is loaded and merged with the current set, since `Input.Release` is a whole set (3.2). If the retirements, counting runs, refused-version map, profile or Unicode tables differ, or the cache holds a segment the seen set does not, it rebuilds [judgement]. A cache that does not decode, or whose hash fails, is discarded. The cache may lag behind the seen set by up to 10 minutes after a crash; what this device committed meanwhile is still named by `own` (4.9).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-53. The tree's code version also forces a rebuild. It is defined, for example, as a constant in `internal/tree` pinned by a golden test of the cache bytes and of `Canonical()` for a fixed record set, so a change to the merge fails until the constant changes.)*

*(Note beside the original, 2026-12-11, by an agent for the main Claude session, after the review of M2's slice 2 (finding tests/codeversion-pin-claims-too-much): the golden test, `TestCodeVersionPinned` in `internal/tree`, catches a change to the merge only where its fixed set shows the change. Until `CodeVersion` 5 the set held placements of every kind, but no applied or void discard, no group of two members, no losing folder placement, no move whose content waits, no refused version that replaces a base, and no deleted file that is not kept, so turning off F-203's void rule, or dropping the chunk list from F-204's group key, left it green [measured by the review at commit `05970f0`, and again by this agent at commit `19c4170`]. The set now also holds one case of each outcome of F-199 to F-210 that it lacked, on nodes of its own (`goldenSet` lists them rule by rule), and both changes fail it; `TestGoldenSetOutcomes` checks that each case gives its outcome. The tree listing of version 5 holds every line of version 4's unchanged and adds the new nodes' lines. Not covered: the lengthened names of `Recovered` (F-210), since a root name that takes "Recovered" would move the set's other nodes in it; collision keys of names that are not ASCII (F-209), which depend on the Unicode tables that the cache key records apart; and any change whose effect only larger sets or other orders show. A change of those kinds passes the golden test, so whoever makes it raises `CodeVersion` by hand [judgement].)*

*(Note beside the original, 2026-12-12, by an agent for the main Claude session: open item open/pinned-set-gaps of the review of slice 2's fixes. The first two of the kinds the note above leaves out now have a fixed set of their own, `goldenNamesSet` in `internal/tree`, which `TestCodeVersionPinnedNames` pins with golden files of its own (`names-cache-v<N>.golden` and `names-canonical-v<N>.golden`, written by the same `-update-tree-golden` flag, so a raise of `CodeVersion` writes both sets' files): `Recovered`'s lengthened names (F-210), and names that are not ASCII whose collision keys fold together (F-209), made only of characters that fold and decompose the same way under Unicode 15 and 17, as 3.5 asks [judgement]. Numbering `Recovered`'s lengthened names from 3, or letting the capital sharp s U+1E9E fold to itself, now fails it, and left `TestCodeVersionPinned` green [measured by this agent with scratch overlays on 2026-12-12]. `TestGoldenNamesSetOutcomes` checks that each of its cases gives the outcome its comment names, and the tree sets hold it, so the independent decoder's tree is compared with the reference merge on it (`TestTreeSets`). Still not covered: a change whose effect only larger sets or other orders show; and the Unicode tables themselves, which the cache key's Unicode field records apart, and under which the set's golden files were written with Go 1.26's tables only [recall: that Go 1.27's tables give the same keys for its characters].)*

**Waiting runs** are not stored: they are judged again from the chain fields in `seen` and `refused` and from the segments present, and only their first-waiting times live in `timers` [judgement].

### 6.3 Crash order relative to vault writes

Every step below can be repeated, so a crash between two writes is repaired by the next refresh, which derives the same result from the folder and the files already written.

- **Commit:** packs, then the own-segment record "pending", then the segment, then "published" and the seen set, then the receipt (4.9).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. Read "packs, then the facts file, then the own-segment record "pending", then the segment, ...".)*
- **Refresh:** `anchors`, which holds the hold record, before any segment of that refresh is merged; refused facts before a segment leaves the seen set and the tree; the seen set before the snapshot is published; the cache last.
- **Unlocking a newer key file:** its `keyfiles` copy and its `anchors` entry, retirements and blocks before its key is used to seal anything or to judge any segment.
- **Accepting the folder:** the key files written back to the folder (`PutNew`, 7.7), then `anchors`, whose set-aside list, accepted-gone marks and hold record change in that one atomic write, then the seen set.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. Read "... then `anchors` ..., then `accepted`, then the seen set": the list of versions that left the view is on disk before the seen set is reset.)*
- **A failed state write** (disk full on the state volume) stops that refresh or commit before it acts: nothing is merged into a published snapshot and nothing is committed on state that is not on disk [judgement].

### 6.4 What is never trusted

- Local state may make the device refuse, wait, hold or stop. It never makes the device accept a segment or a version that the folder does not authenticate. The one thing it keeps without the folder is the device's own current key: a key whose key file this device authenticated, and whose file later left the folder, stays current, but the device writes nothing under it until the person accepts the folder, and accepting writes that file back first (7.7). Design 5.2 calls state "rebuildable, never authoritative"; since R7-5, retirements outlive the folder, so this document reads that as "authoritative only to refuse" (M2-D19).
- The cache is used only when its key matches and its hash checks; its records are the folder's, merged before.
- State never holds a secret: no vault key, history key, recovery key or password, only ids, tags, hashes, counts, times, names, and copies of key files, which hold keys only as the vault folder carried them, wrapped or sealed. A test searches every state file for the bytes of every key a scenario used (11.6).
- Times in state come from the engine's injected clock (design section 9, "injectable clock"). A first-seen time in the future, after the clock went back, is reset to now [judgement].

## 7. Key files and the acceptance filter

### 7.1 Recording after authentication, Locked, and an older vault

- **The vault id (F-171).** The device records the vault id of the first key file it authenticates. From then on it ignores key files of any other vault id for unlocking, recording, Locked, forks and minWriter.
- **Entries, not just numbers (F-081).** The device records an entry for each key file of its vault that authenticates (6.2), never a number from an unverified header (`KeyFile.Unverified`, M1 code). The **marks**, the highest `fileGen` and key generation, are the maxima over the entries whose key is not superseded and whose file the person has not accepted as gone (7.7). So when a key id becomes superseded (7.2), its entries stop counting, and a high `fileGen` written by an old key's holder before the replacement stops counting once the replacement is seen (F-167; M2-D22). An entry whose file merely disappeared still counts: that is how a rollback is noticed. An entry accepted as gone counts again as soon as a file with its SHA-256 is back in the folder.
- **A below-floor key file (F-083, RC-2).** It is not recorded until the recovery key authenticates it; then F-081 applies to it like any other. This finishes SC-04.
- **Locked: new vault key (F-082, proposed F-224).** A key file of the vault, not set aside, that the device cannot authenticate, stops writing when its unverified `fileGen` is above the recorded mark (F-082) or its unverified key generation is above the device's **current key generation** (design 5.2, Condition 7). The current key generation is the smallest key generation among the device's authenticated, not superseded key files of its current keys [judgement: the smallest, so an extra file of the current key that claims a huge generation cannot hide a real newer key; M2-D23]. This Locked state also lasts while the hold record names a trigger that is neither authenticated nor set aside, whether or not that file is still in the folder (7.6). So Commit stays refused for as long as the hold lasts, and a trigger that leaves the folder cannot leave the device writing while it ignores everyone else's changes (M2-D57).
- **Locked: weaker settings (F-191).** When that file's password slot was refused by F-076, the reason is the weaker-settings state, and the recovery key is offered (M4's text).
- **Locked: another build (F-165).** After the device has authenticated a key file, a key file refused by F-027 stops writing. Such a file is not decoded past its common header, so its vault cannot be checked; any such file in `keys/` counts [judgement].
- **An older vault (design 5.6 step 2, proposed F-223).** When the highest `fileGen` or key generation among the authenticated, not superseded key files present in `keys/` is below the recorded mark, the device writes nothing and says "An older vault is being served". A correctly named key file that is listed but not delivered counts as present for 24 hours after the device first saw it, and as missing after that [judgement], so junk left at the name of the newest key file cannot hide a rollback for good (M2-D64). The state ends when a file that reaches the mark is present again, or when the person accepts the folder (7.7).
- **The effective minWriter's key-file half (F-189)** is the highest `minWriter` among authenticated, not superseded key files of the vault (4.10).
- **What remains for M7 (R7-6).** Two gaps are left by a holder of the current key, such as a device stolen before any replacement. Both are M7's and the specification's to close, since the reader cannot tell the forged file from a real one: it is sealed under the current key.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-32. A third gap: a holder of the current key can make every device read-only for good, with a key file whose `minWriter` is above every build (M1 refuses only 0) or with a segment holding a must-understand record. F-189 or F-036 then stops every write, including the key replacement that would cure it. M7 and the specification must let `replace-key` write while F-189 or F-036 stops other writes.)*
  - *A huge `fileGen` or key generation.* The holder can write an authenticatable key file with a `fileGen` near 2^63 or a key generation near 2^32. Until something supersedes it, F-081 records those numbers, and a later password change or key replacement may then be unable to write a higher one (F-166). The current-key-generation rule above keeps Locked and the hold working against it; the rest is M7's to close, as the design says.
  - *A planted `cutoff` block.* Call the current key K_g and the key it replaced K_g-1; K_g's key files list K_g-1 in their `history` block, so whoever holds K_g also holds K_g-1. Before the owner replaces K_g, the holder writes segments under K_g-1 with a fresh tag and withholds them. Then it adds a key file for K_g whose new `cutoff` block retires K_g-1 and lists a run ending at the last withheld segment; the block is valid under F-067, F-068 and F-168. Every device that holds K_g authenticates that file and counts the block (7.2), and the owner's key replacement copies it into the new key's file, as F-069 and F-190 require. Once the holder releases the withheld segments after the replacement, every device accepts them, against SC-43 (j). M2's reader follows F-069 and counts the blocks the newest key's files carry. The fix belongs to the writer side: for example, copy forward only the blocks that a key replacement or a fork chaining wrote, or have the replacing device check each run it copies against segments it merged itself [judgement]. M7 adds a case to SC-43 for it (13.1, item 3).

### 7.2 The keys a device holds, current keys, supersession and retirement

- **The key ring.** A key the device holds is **proven** when a key file whose header names that key id has authenticated under it on this device: from the keychain, the password, the recovery key, or a `history` entry checked this way. Other keys come from the `history` blocks of authenticated, not superseded key files of the current keys. A proven key always wins over one from a `history` block. If two `history` blocks give different keys for one id, both are kept and each is tried [judgement: a bad entry costs one failed open] (M2-D42). Keys stay in memory only; M4 stores the current one in the keychain (`KeyForKeychain`).
- **Supersession is sticky (proposed F-213).** A key id X is superseded when an authenticated, not superseded key file lists X in its `history` block with a key under which a key file of X authenticates (F-167), or that equals the proven key the device holds for X (constant-time compare) [judgement]. The device records it and never drops it, so an old key's files can never become current again, even if the newer key file later leaves the folder.
- **Current keys (proposed F-213).** The header key ids of the device's authenticated key files of its vault that are not superseded, whether the file is still present or only remembered in `anchors`. During an unresolved key fork there are two (F-085).
- **Retired keys (proposed F-214).** Every key id in the `history` block, or in a `cutoff` block's retired list, of an authenticated, not superseded key file of the vault, plus every key id the device recorded as retired, minus the current keys. The device records retirements only from key files of its current keys, and never drops one, not even when the person accepts the folder (R7-5).
  - This follows the design's fail-closed rule, "Every key in the `history` block of an authenticated key file is retired" (correction beside 8.5). F-185's wording ("a key that no `cutoff` block ... retires") admits a `history` key that no block retires; the specification change rewords F-185 to point to proposed F-214 (M2-D24).
  - **A current key is never retired.** Without this, a holder of an old key could, before the device sees the replacement, write a key file for the old key whose `history` block lists the new key's id with made-up key bytes. The design's rule would retire the new key, and R7-5 would keep it retired for good, refusing every new change. Legitimately retired keys are always superseded, because key replacement lists every retired key in the new file's `history` with its real key (F-070), so the exception never spares a key that should be retired.
    *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-52. The support is F-168 (retired ids are in the same file's `history`) and design 8.5 (the history holds the real key), enforced on readers by F-167, not F-070; and "always superseded" is [judgement]: it holds for files a correct writer makes.)*
- **Counting runs (proposed F-215).** A `cutoff` block **counts** while an authenticated, not superseded key file of a current key carries it, whether that file is still in the folder or only remembered in `anchors`, including the blocks such a file copied forward (F-069, F-190). This is R7-6's "the authenticated key file of the device's newest key". Only the runs of counting blocks count. A block the device recorded from a file whose key later became superseded keeps its retirements (R7-5), but its runs stop counting unless a counting file carries the same block, compared by body hash (M2-D25). A block in a file of a superseded key, such as one an old key's holder writes with a high `fileGen`, never counts (SC-43 (q)). `TestCountingBlocksFollowNewestKeyFiles` tests all three cases (11.6).

### 7.3 The acceptance filter

The filter decides, for each segment under a retired key, whether it is **accepted**, **waiting** or **refused**. It runs before the newer-format rule, the fork rule and the withholding check (F-185, specification section 11).

**The walk (proposed F-216).** The engine keeps, for every delivered segment under a key it holds, its full SHA-256, device tag, sequence number, previous-segment hash and key id. For merged and refused segments these live in `seen` and `refused` (6.2), so judging them again reads no segment; segments that wait or are held are few, and are read again at Open [judgement]. For each counting run with tag t, count c, newest sequence n and newest hash H:

1. Start at the segment whose SHA-256 is H. If none is delivered, the whole run waits (7.4).
2. Step i, from 0 to c - 1: the segment must carry tag t, sequence number n - i, and a key that the run's block retires. If so, it is accepted. If not, the walk stops and the run is reported as inconsistent [judgement]; segments below it are not accepted by this run.
3. If i + 1 < c, go to the segment whose SHA-256 is this one's previous hash. If it is not delivered, the walk stops: the part of the run below it waits (7.4).
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-8. In steps 1 and 3, read "delivered, or recorded with its chain fields in `seen` or `refused`" for "delivered". Those fields were authenticated when the segment was read, so a walk continues through a recorded segment whose file has left the folder; only a predecessor this device never merged, refused or recorded can stop a walk. A recorded segment that a walk accepts but whose file is absent cannot be merged again: it stays as it is (missing from the seen set, which the sentinel reports, or kept in `refused`) until its file returns. Residual: a device that never read the vanished segment still finds a gap there, R7-3's gap (7.4).)*

F-068 keeps n at least c, so a walk never goes below sequence 1. Requiring each segment's key to be one the block retires keeps a run inside its block's keys: F-070 builds runs from segments "merged under any of those keys" (M2-D26).

**Classifying a segment S under a retired key k (proposed F-217, F-218).**

- **Accepted** if some walk reached it.
- **Waiting** if a run of S's tag stopped at a missing segment and S's sequence number lies in that run's range below the gap; or while the device sees a key file of its vault, not set aside, of its current key generation, that it cannot authenticate, or a delivered segment under the key id of such a file (R7-18). The second condition counts only key ids that a visible key file names: a junk segment under a random key id does not keep every refusal waiting for ever (M2-D27).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-30. This waiting gets a first-seen time and a `Status` fact, reported after 24 hours (5.8), so an unreadable key file that starts no Locked state cannot silently stop every refusal.)*
- **Refused** otherwise.

**Judged again, not once (proposed F-219).** Classification is recomputed whenever the keys, retirements, counting runs or the conditions above change. A refused segment can become waiting (a fork's other key file arrives, R7-18) and then accepted (a key file that chains the fork's losing key copies its blocks forward, F-071, F-190). The refused facts are then dropped and the segment is merged. M3 must expect a refused base to come back [judgement; the design treats refusal as final] (M2-D28).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. A refused segment that becomes waiting keeps its facts and its line until it is accepted; a merged segment that becomes waiting leaves the tree like a refused one (5.3 step 5).)*

**Cases the filter's tests give** (design 11.3's notes on SC-43): a forged segment with a listed tag and a sequence inside a run is off the hash chain and refused (c); both branches of a forked tag are accepted (h); the runs on both sides of a gap are accepted, and a predecessor still missing is reported after 24 hours (i); a predecessor released by an old key's holder after the replacement is outside the count and refused (j); a segment under a fork's losing key past the chaining block's runs is refused (k), and those the chaining device merged stay accepted (r); a block in a file of a key that is not current is ignored (q); a refused segment's later disappearance changes nothing (p). The golden `vault-replaced-key` is a fixture: its two segments under the first key form one run of count 2, and both are accepted.

### 7.4 Waiting runs and their report

A run waits from the point where its walk met a missing segment. The engine records, in `timers`, the run (its block's body hash, tag, newest sequence, count), how far the walk got, the missing SHA-256 and when it first waited. After the 24-hour grace of design 6.6, `Status` and `doctor` report it ("waiting for the provider to deliver" the run's segments). The way out of a gap that never fills is a trade M7's design puts to the owner (R7-3); M2 only reports it.

### 7.5 Refused segments, their facts, and reversal

- **Inert (F-185, R7-21).** A refused segment is not merged, is not in the seen set, does not count toward its tag's highest sequence number, and none of its records or seen-list entries triggers the newer-format rule, a fresh tag, the fork check or the withholding check.
- **Kept.** CloudCrypt never deletes it (design 8.5, F-022). `doctor` lists each refused segment. Writing its files out through `plainout` after a typed confirmation (design 8.5 correction, R7-14, R7-17) has no milestone in the design; it goes with `doctor` in M4 [judgement]. M2 gives it `ReadRefused` (5.1, 5.7), which reads a refused version's content by version id under the key that sealed it, since only the engine holds retired keys (M2-D70).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-17. `ReadRefused` takes the chunk list and inline table from the refused segment while it is present, and answers "gone" once it has left (5.7).)*
- **Facts for rows 24 to 27 (R7-22, and the follow-up beside 8.5).** When a segment is refused, the engine records, before anything else changes (6.3): for the segment, its ids, tag, sequence, label and time as written, and whether this device sealed it (by the own-segment record, R7-1); for each version in it, its node, kind, bases and whether it is own; for each `put` this device did not seal, its chunk list and key id; and the exact bytes of this device's own refused `delete`, `discard` and `raise-min-writer` records. A refused segment that later disappears from the folder changes none of this (SC-43 (p)).
  - R7-22 words the facts "for each path whose base came from it". Paths are M3's mirror table, so M2 records them per version id, and M3 joins them to its rows (M2-D29).
  - The design keeps a "chunk-id digest" of each quarantined version. M2 keeps the chunk list itself: chunk boundaries are not part of the format (F-158), so a thief's file cut with other chunk sizes would never match a digest of the mirror file cut with this device's sizes, and row 26 would then commit the thief's content as the person's edit. `MatchContent` splits the mirror file at Q's own lengths instead (5.1; proposed note beside the R7-8 follow-up; M2-D29).
  - The "nearest accepted ancestor A" of each refused version is derived, not stored: the tree replaces a refused base by its bases until it reaches versions that are not refused (3.3 step 2). It can be several versions, when a base lists several ids; it can be none, when only refused records made the node; and it is unknown while an ancestor has not arrived, which M3 treats as an incomplete view (row 13) [judgement].
- **Reversal ("The other order", design 8.5).** A merged segment that becomes refused, for example after the device unlocks the newer key file that retires its key, has its facts recorded, then leaves the seen set without counting as missing, then leaves the tree (`Input.Remove`). M2 commits nothing for it; M3's rows 24 to 27 restore the accepted version or move the refused copy to the trash.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. The same holds for a merged segment that becomes waiting: M3's rows 24 to 27 treat it as refused. `Status` shows it as waiting, not on the refused line. If a walk later accepts it, its facts are dropped and it merges again (7.3). Residual: during a real key fork (R7-18), a legitimate merged segment that no walk accepts leaves the view until the fork resolves; M3 moves its copy to the trash or restores the earlier version, and it comes back when accepted. Nothing is lost.)*
  - The segment may already have left the folder when it is refused. Its facts then come from what the device kept: the exact bytes of this device's own `delete`, `discard` and `raise-min-writer` records from `own` (4.9), and other writers' chunk lists from the tree, which holds them for heads (3.3 step 10). A version whose chunk list the device no longer has is recorded with its list unknown (`RefusedVersion.Chunks` nil), and M3 treats a path based on it as an incomplete view, row 13 [judgement] (M2-D60). `TestReversalAfterSegmentLeft` tests this (11.6).
    *(Note beside the original, 2026-12-09, by the main Claude session: slice 3 review, finding fitness/refused-put-bases-unknown-unrepresentable. A version's bases can be unknown here too: when such a segment's rows were dropped by a rebuild (layout LR-10), only its facts file remains, and facts files keep no bases (M2R-9). A `put` recorded with no bases would then read as a first put, and its nearest accepted ancestor as "none" where it is "unknown". So `refused` records whether each version's bases are known (`RefusedVersion.BaseKnown`, built like `ChunksKnown`), and the engine leaves a version whose bases are unknown out of the tree's refused-version map, so a base naming it stays a pending name, which M3 treats as an incomplete view (row 13).)*
- **The warn-only line (design 7.5, R7-15).** `Status` lists each refused segment with its label and time as written, whether this device sealed it, and whether the person acknowledged it (`Acknowledge`). The line persists until acknowledged on each device: other devices cannot link a later commit to an earlier refused segment, so it cannot clear itself there [judgement; design 8.5 says a legitimate device "appears there until it unlocks the new key and saves its changes again"].
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-18. The premise is wrong: `refused` keeps each refused segment's tag, sequence number and SHA-256, and the writer's next segment of that tag names that SHA-256 as its previous hash (4.7, F-104). So a refused segment's line clears on every device once a merged segment under a current key of the same tag chains to it by previous hash, directly or through the same tag's later refused segments. `Acknowledge` stays for the rest; the remaining departure is M2-D73 (M2R-42).)*
- **Report-only does not stop the record.** Refused facts are recorded during report-only too, so nothing is lost when it ends [judgement].

### 7.6 The merge hold

- **Start (proposed F-220).** In a refresh, after `keys/` and before any segment, the device finds a key file of its vault, not set aside, that it cannot authenticate and whose unverified key generation is above its current key generation. That covers a real newer key file, a planted one (R7-10) and a below-floor one (RC-4). Two more cases start it, both failing closed [judgement] (M2-D32, M2-D64):
  - a correctly named key file that is not delivered yet and whose name's `fileGen` is above the recorded mark. Its header cannot be read until it arrives, and R7-4's "a segment first listed in the same refresh as the newer key file is held" must hold while the file is still arriving too;
  - a key file of another format minor, whose generation cannot be read.
  The hold record (the triggers and the start time, in `anchors`) is written before anything in that refresh is merged.
- **One rule for planted files.** A key file of any kind that the device cannot read may start the hold and stop writes, because a key file can carry a real key replacement and has a way out: setting it aside. A segment the device cannot read (another format minor, a newer reader) never stops writes or merging (5.5): it cannot replace a key, and no set-aside exists for it. Holding merging for an other-minor key file goes beyond F-165's "stops writing and keeps reading": merged data stays readable, but new changes under the current key wait. A note beside F-165 says so (M2-D32).
- **Effect.** No segment under a current key that is not already in the seen set is merged. That includes a segment first listed in the same refresh as the key file (R7-4), and one that was waiting or not delivered before and arrives during the hold. Segments merged before the hold stay merged, and the mirror keeps the last merged state. "Newly arrived" is read as "not yet merged", which needs no further record and survives a restart, since the seen set and the hold record are on disk (M2-D32). Segments under retired keys still go through the filter. Segments under the new key wait for it (F-187): the correction's "Segments under the new key merge as they arrive" can happen only after the device holds that key. Commit is Locked throughout.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-14. Read for "Segments under retired keys still go through the filter.": segments under retired keys still go through the filter, but a `cutoff` block first recorded while the hold is on does not count until the hold ends. A segment under a retired key that is not in the seen set, and that only such a block would accept, is held. At the hold's end, counting is recomputed (7.2): on unlock, the old key's file becomes superseded, so its blocks count only if the new key's file carries them; on set-aside, they count as recorded. Residual: a legitimate block that arrives during a hold waits until it ends, with no loss; a block planted before the replacement is seen stays 7.1's gap, M7's.)*
- **End.** When every trigger is authenticated or set aside. On authentication, the new key becomes current and the old one retired, and the held segments are judged by the new file's counting runs: in the usual order, the new key file before a thief's segment, the thief's change never reaches the mirror. On set-aside, the held segments merge as before (R7-10, SC-35). A trigger that has left the folder, or that never finished arriving, can no longer be authenticated, so the hold would last for ever. `PlanAcceptFolder` lists such a trigger, and accepting the folder sets it aside by what the hold record names (7.7), which ends the hold (M2-D57). `Status` says whether each trigger is still in the folder (5.8).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. A set-aside entry made for a trigger that was not in the folder or never finished arriving is flagged "absent when set aside". It lapses when a file with its object id (or, if it was known, its SHA-256) is next delivered whole. That file is then judged as newly seen: it can start the hold and Locked again, the person can unlock it, or set it aside again by its SHA-256, an entry that does not lapse. Junk left at a name never hashes to that name, so it stays set aside. Residual: between the acceptance and the file's arrival the device behaves as before it saw the replacement; once the file arrives and is unlocked, reversal (7.5) and M3's row 24 repair it, with no loss.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-36. A trigger recorded while not delivered also ends once the file, read whole, would not start the hold: a file of another vault id (F-171), a malformed file, or one whose key generation is not above the current key generation. F-082 can still Lock on such a file under its own rule.)*
- This is the correction beside 8.5, which wins over the revision 7 notes beside 7.5 and over SC-43f's wording ("merges nothing that arrived after the newer key file"). M7 updates SC-43's rows; M2 extends SC-35's expected result to the hold and its end, in the change that adds SC-35's test.

### 7.7 Locked states, setting aside and accepting the folder, as engine API

- **Unlock (addendum 2, fix 1).** `Unlock` tries its unlocker on the key files the device cannot authenticate yet, highest `fileGen` first, set-aside files included, within F-077's caps. "Every later Refresh ignores that file" applies to the Locked check, the hold, the older-vault check and R7-18's condition; the unlock path still tries it, and a set-aside file that authenticates leaves the list (design 7.5; proposed F-225).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-21. When the only files `Unlock` could try are not delivered yet, it returns an error of class `wire.Waiting`, not `format.ErrUnlock`, so a correct password is never called wrong while a new key file is still arriving.)*
- **PlanAcceptFolder** reports what the device last saw and what the folder shows now: the recorded marks and the folder's; the seen segments missing or changed; the key files that cannot be authenticated, each with its reason; hold triggers that are no longer in the folder; the newest key file of each current key that has left the folder and will be written back (step 2 below); and which durable state files were damaged, with what accepting will rebuild and what is lost (the table below). M4 shows it and asks for the typed phrase.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-6. The plan lists such a file as "to be written back under another name" (step 2).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-26. When the folder holds a different vault (5.6), `PlanAcceptFolder` refuses, and nothing is written back.)*
- **AcceptFolder(u, plan) (proposed F-226)** needs a fresh unlock with the password or the recovery key; a keychain key is refused (design 7.5). It checks the plan is still what the folder shows, then:
  1. **Authenticates `u`** against the key files present and, for files that left the folder, the copies in `keyfiles` (6.2). It must open a file of a current key; an unlocker that opens only an older key's files is refused (5.2 step 4). If both copies of `anchors` were damaged, `anchors` is first rebuilt from those files (the table below).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. Before that rebuild, every copy in `keyfiles` counts, since it was authenticated before it was stored (6.2) and its header is trusted local state that may only refuse (6.4). If `keyfiles` holds a copy that `u` cannot open whose header key generation is above that of every key file `u` opens, AcceptFolder refuses with `ErrStaleKey` and changes nothing. So an old password or old recovery key cannot make a retired key current again after `anchors` is damaged. Copies a planter puts in the vault folder never count; only `keyfiles` copies refuse.)*
     *(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding spec/f226-m2r5-refusal-not-limited-to-damaged-anchors. The refusal of the M2R-5 note above applies only when `anchors` must be rebuilt: both its copies are damaged, or it is missing while the manifest names it (6.1, M2R-25), as the M2R-5 note on the `anchors` row of the table below and the M2R-5 note beside M2-D68 say. With `anchors` intact, this step only checks that `u` opens a file of a current key, present or in `keyfiles`. The specification's F-226 now says so.)*
  2. **Writes back the current key's key file.** For each current key whose newest authenticated key file has left the folder, it writes that file's exact bytes back from `keyfiles` with `PutNew`. The bytes and so the name are the same as before, and they hold only wrapped keys and sealed blocks. If a write fails, AcceptFolder stops and changes nothing else. Without this step the device would go on sealing under a key that no key file in the folder holds: devices that never unlocked it would keep those segments waiting for ever (F-187), the recovery key could not recover it, and the devices would split for good (M2-D55).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-6. A key file counts as having left the folder here also when its correct name holds other bytes and has counted as missing under 7.1's 24-hour rule. If `PutNew` returns `ErrNameTaken`, AcceptFolder writes the same bytes with `PutNew` under `keys/<fileGen>-<hash32>-restored-<k>.cck`, for k = 1, 2 and so on up to 16, taking the first name `PutNew` accepts. That name does not fit F-015, so every reader reads the file by content (F-019), and it then counts as present for the older-vault check and the marks. Only when all 16 names are taken does the step fail. The junk stays at the correct name, since F-022 forbids removing it; `doctor` lists the restored copy as misnamed and the junk as not delivered yet, which needs text in M4 (M2-D71).)*
  3. Sets aside every key file of the vault that cannot be authenticated and would Lock, hold or count for R7-18, by its SHA-256, with the date; and every hold trigger that is no longer in the folder or never finished arriving, by what the hold record names.
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. Entries made here for a trigger that is not in the folder or never finished arriving carry the flag "absent when set aside", and lapse as 7.6 End now says.)*
  4. Marks every `anchors` entry whose key file is gone from the folder as accepted gone, so the marks become those of the files present. An entry accepted as gone counts again if its file returns (7.1).
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. A step comes between steps 4 and 5: AcceptFolder writes the AcceptResult list to the durable file `accepted` (two copies) before the seen set is reset. `Vault.PendingAccepted` returns it after a restart, until the caller confirms each entry with `Vault.AckAccepted`.)*
  5. Resets the seen set to the accepted segments present, and the tree with it. Other durable files whose two copies were damaged are rebuilt as the table below says.
     *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-8. The chain fields of seen segments that the acceptance drops are kept in `seen/xx` as "gone" entries; they continue walks (7.3) and never count for the sentinel.)*
  6. Keeps every retirement, every superseded key, every block recorded from a current key's file, and every `own` and `refused` record (R7-5).
  7. Ends a merge hold whose triggers are now all authenticated or set aside.
  8. Persists, in the order of 6.3.
  After it, the device seals only under a current key that an authenticated key file present in the folder holds, which step 2 ensures. It never makes a retired or superseded key current (M2-D43).
  `AcceptResult` lists the versions that left the view, own versions first: the versions of merged segments the acceptance dropped, from the tree, and the versions of this device's published segments that are no longer in the folder, from `own` (4.9), whether or not any tree of this session held them. The second source matters after a crash: a version committed just before the crash may be missing from the cache, and its segment may then vanish before any tree merges it again. M3 needs the list: such a version exists only in this device's mirror, and M3 must commit it again from the mirror if the mirror still matches it (M2-D47, M2-D60; 13.1).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. Read "from the facts files of the dropped seen segments" for "from the tree". The tree can be rebuilt after a seen segment vanished (new Unicode tables, a lost or stale cache), and the vanished segment cannot be read again, so the tree may no longer hold its versions. Residual: a one-copy facts file of another device's segment that is damaged while that segment is also gone loses those version ids; `doctor` then names the segment by tag and sequence number ("versions unknown").)*
- **Accepting with damaged state.** When both copies of a durable file are damaged (6.1), the vault stops (`StopStateDamaged`) and accepting is the way out. What it rebuilds:

| File | Rebuilt from | What is lost |
|---|---|---|
| `anchors` | the key files present and the copies in `keyfiles`, each authenticated again with the keys `u` gives: entries, supersession (F-167), retirements, counting blocks and marks | the set-aside list (the plan lists those files again and this acceptance sets them aside again), accepted-gone marks, the old hold record (a new one comes from the files present) |
| `keyfiles` | the key files present | copies of key files that left the folder, so step 2 cannot write them back; if `anchors` is damaged too, retirements and supersessions known only from those files are lost, a residual stated in 13.1 |
| `seen/xx`, `seen/tags` | the accepted segments present (step 5) | nothing the acceptance does not drop anyway |
| `own` | nothing: the device draws a fresh tag (4.8) | which segments this device sealed, so its own refused segments are treated as anyone's (rows 25 and 26 instead of row 24), and own versions that left the folder can no longer be named in `AcceptResult`; `refused` still marks as own the segments refused before |
| `refused` | the refused segments still in the folder, judged again | the facts of refused segments that left the folder; M3 then sees those bases as absent (row 13) |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. In the `anchors` row, add: an unlocker that opens only keys older than a `keyfiles` copy is refused (step 1).)*

  `TestAcceptWithDamagedState` checks each row: one damaged copy is repaired from the other with no stop; two damaged copies stop the vault, and accepting rebuilds as stated, keeping a retirement that `keyfiles` still shows (11.6).
- **SC-35** runs on real files: plant a key file with a higher `fileGen` and key generation that no held key opens; Refresh shows Locked and the hold; Commit writes nothing; segments merged before still read; no number from the file is recorded; `AcceptFolder` sets it aside, so the next Refresh shows no Locked state and the held segments merge; then the file is made to authenticate (a real key file opened by a newer password), and it leaves the set-aside list.

### 7.8 The line between M2 and M7

- **M2 builds the reader side:** current, superseded and retired keys; counting runs; the walk; accepted, waiting and refused; the hold; the refused facts; reversal at the tree level; the waiting-run report. M2's tests build their key files with `format.EncodeKeyFile`, whose `Cutoffs` field takes blocks a caller builds (M1 code), so M2 needs nothing from M7.
- **M7 builds the writer side:** `replace-key`, choosing the runs (F-070), chaining a fork's losing key (F-071), the pre-check, J7's prompts, SC-36, SC-37 and SC-43, the way out of a gap (R7-3), and the two gaps of 7.1 left by a holder of the current key: the old high-`fileGen` gap (R7-6) and the planted `cutoff` block.
- **A departure.** The correction beside 8.5 says "M7's design restates the whole mechanism under the conditions R7-1 and on ... before any code uses it", while R7-26 gives the reader side to M2. M2's code uses the mechanism first, so this document restates the reader side under R7-1 to R7-22 (sections 7.2 to 7.6), and its delta check is that check for the reader side. M7's design restates the writer side (M2-D34; owner question 3 in section 13).

## 8. The simulator and the five invariants (`internal/sim`)

### 8.1 What it is made of

Everything is in `_test.go` files of `internal/sim` (M2-D35), so its code may import the engine, the store and the format kit while the non-test package imports nothing, as `internal/archtest` requires.

- **Provider:** the cloud copy of one vault folder, a map from relative path to bytes, with a log of every write and snapshots it can serve again (an older folder).
- **Device:** a local vault folder in a temporary directory, read and written through the real `store.Folder`, so the simulator also exercises F-016 to F-021 as on disk; a temporary state root; an `engine.Vault`; a fake clock; `seal.TestOnlySource` seeded per device; a label. Helpers build batches the way M3 will, with bases from the device's last view: `Put`, `Edit`, `Delete`, `Move`, `Discard` and `Resolve`, which on a node whose discards are void commits a `put` naming every live head (3.3 step 5).
- **Sync client:** one per device, moving files between the device's folder and the provider in both directions, with a fault plan.
- **Scheduler:** one seed (`math/rand/v2` with PCG) chooses every step and every fault; the seed is printed on failure and a flag replays it. A concurrent mode runs devices' refreshes, commits and reads in goroutines, so CI's Linux race job (`go test -race ./...`) checks the engine and state under concurrency (design 11.4).
- **Oracle:** the receipts of every successful commit, which segments a scenario expects to be refused, and every fault injected.

### 8.2 The faults

Each fault has a test of its own that fails if the fault silently does nothing.

| Fault | What the sync client does | Scenarios |
|---|---|---|
| delay | delivers a file k steps later | all |
| reorder | delivers pending files in another order | SC-05 |
| duplicate | delivers a file again, and a copy under another name | SC-09 |
| drop then deliver | withholds a file, then delivers it | SC-27, withholding |
| conflicted-copy rename | delivers a file under a sync-client conflict name | SC-07 |
| truncate | delivers a prefix at the final name, the rest later or never | SC-06 |
| empty placeholder | puts zero bytes at the final name, filled later | SC-08 |
| clone | copies a device's folder and state root to a new device with the same tag | SC-03 |
| offline gap | stops a device's client both ways while it commits | SC-24, SC-01 |
| permanent drop | removes a file the device already merged | SC-28 |
| serve older | replaces a device's folder with an older provider snapshot | SC-17 |
| read error | makes `Get` fail for a while, as an online-only file does | 5.4 |
| plant | adds a forged key file or a junk segment | SC-35, 7.3 |

### 8.3 How a scenario is written

```go
// TestSimTwoDevicesEditOneFile checks that two devices editing one file
// before they sync keep both versions, that the later edit holds the plain
// name, and that every device shows the same data.
// Scenario: SC-01 (partial).
// Break it by: in tree, choose the winner by the smaller (written time,
// version id).
func TestSimTwoDevicesEditOneFile(t *testing.T) {
	sc := newScenario(t, 1)
	desk, phone := sc.device("desk"), sc.device("phone")
	desk.put("Shared/plan.txt", "first")
	sc.syncAll()
	sc.offline(desk, phone)
	phone.edit("Shared/plan.txt", "phone edit")
	sc.clock.advance(time.Second)
	desk.edit("Shared/plan.txt", "desk edit")
	sc.online(desk, phone)
	sc.quiesce()
	sc.wantContent(desk, "Shared/plan.txt", "desk edit")
	sc.wantConflictHeads(desk, "Shared/plan.txt", 1)
	sc.checkInvariants()
}
```

**Quiesce** stops every fault, brings every device online, delivers every provider file whole, gives every device the keys the scenario says it has, and refreshes each device until nothing changes.

### 8.4 The invariants, checked after every scenario

1. **No accepted version is lost** (design 11.4 with R7-34). Every version in the oracle is present on every quiesced device, with two exceptions that the oracle records as it injects them. The first is the versions of segments the scenario expects to be refused under 8.5. The second is the versions whose every holding segment a "permanent drop" fault removed before some device merged it, or that left a device's view when the scenario accepted the folder: in M2 nothing can bring those back, since only M3 commits again from the mirror (7.7). For them, M2 checks that the writing device's `AcceptResult` names its own ones. For a legitimate device's own refused versions, M2 checks that they are recorded as own and refused. Committing both kinds again (row 24, and from `AcceptResult`) is M3's, and M3's form of the invariant requires their content back.
2. **Every device that has all files shows the same tree.** Devices with the same keys, the same refused-version map, the same released orphans and the same names profile produce byte-equal `Canonical()` listings. Conflict-copy names are not in the listing (C4; M2-D39).
3. **No plaintext in the vault folder.** Every file name and body in the provider and in each device's vault folder is searched for every 12-byte window of each planted file content, name and label, and for the raw bytes of every key, password and device tag, so a tag written outside a sealed block is caught too (F-100), as `TestVectorsNoPlantedPlaintext` does for the vectors. So that the check cannot pass by having nothing to find, it also reads the vault through a device and fails unless every marker is in the plaintext the vault holds.
4. **In M2: no vault file is ever changed, renamed or removed by CloudCrypt.** The provider's log may show only new files, and removals or changes the scenario injected (F-022). The design's wording, "a sweeper (M8) never deletes a referenced pack", checks nothing before M8; M8 restores it (M2-D39).
5. **A replayed older folder is reported.** After every "serve older" or "permanent drop" fault that removes a file the device had merged or authenticated, the device's next refresh shows report-only or "an older vault is being served", and it commits nothing until the file is back or the scenario accepts the folder.

## 9. Scale budgets and measurements

### 9.1 What was measured while drafting

On one Apple M4 Max, macOS 26.7.3, APFS, warm caches, Go 1.26.0 [measured]:

- Listing 100,096 files of 2 KiB in 256 shard folders with each file's size and modification time: 0.16 to 0.17 seconds per pass, about 47 MB allocated per pass. `Lstat` of the 256 shard folders: 0.3 ms.
- Reading those 100,096 files one after another: 3.6 seconds, 36 µs per file.
- In a scratch copy of the repository, `format.OpenSegment` plus SHA-256 of a one-record segment of 2.4 KB: 6.2 to 6.4 µs; of a ten-record segment of 22 KB: 45 to 47 µs.
- A reader of this drafting measured `names.CollisionKey` at 0.33 µs for an ASCII name and 1.55 µs for an accented one, a Go map keyed by 32-byte ids at 56 to 84 bytes per entry, and a flat id array with a 32-byte row at 64 bytes per version.

From these [judgement]: start-up with the cache at 100,000 segments needs about 1 to 2 seconds on that machine (listing, state, cache, sentinel). Rebuilding without the cache needs about 5 seconds single-threaded (3.6 s of reads, 0.6 s of decoding, about 1 s of merging), less with parallel reads. Cold caches, slower machines and Windows were not measured.

### 9.2 Start-up at 100,000 segments (SC-44, Condition 13)

- **Target.** 10 seconds, with the merged-tree cache (design 6.4, 11.4).
- **How.** A test generator writes a vault folder of 100,000 segments with `seal.TestOnlySource` and a fake clock: three device tags, mostly small inline commits, some with packs, about 390 files per shard. It writes them with `PutNew`, or, to save time, with a test-only writer that skips flushes, since start-up only reads. The cache is built once. Then a cold `Open` is timed from start to the first snapshot, recording the listing, state load, cache load, sentinel check and memory. For information it also times an `Open` after 100 new segments, and a full rebuild without the cache.
- **Scale.** One device at the segment budget writes about 120,000 segments a year, so 100,000 is less than one device's budgeted year. M2 measures the target point and reports the curve up to three devices at budget, about 360,000 segments [judgement] (M2-D48).
- **Where.** On the owner's Mac for the record, and nightly in CI. The measurement is a Go benchmark, `BenchmarkStartupWithCache` in `internal/engine`: a function that `go test -bench` runs to measure, which plain `go test` skips. It is not a test because a Test or Fuzz function of a package that implements the specification must cite a rule (`TestRuleCoverage`), and start-up time is no rule of the format. It fails, with `b.Fatal`, when an unchanged folder decrypts any segment at start-up, and nightly when start-up passes 10 seconds. Every CI run also runs it once at 2,000 segments (`-bench BenchmarkStartupWithCache -benchtime 1x`), and the nightly job at 100,000 [judgement] (M2-D65).

### 9.3 Segment budget (SC-44, C19)

- **Target.** 10,000 segments per device per month, a target M2 measures, not something the floor guarantees: one segment every 5 seconds allows about 518,000 a month (design 6.4).
- **How.** A month-long workload replayed through the engine with a fake clock and the floor: an office day of saves every 30 to 60 seconds on a few files, an application that autosaves every minute, a burst of saves every second for an hour a day, a 10,000-file import, and renames [judgement for the mix]. `BenchmarkSegmentBudgetMonth` in `internal/engine` reports the segments per month as a metric (M2-D65).
- **Missed by construction.** By this workload's own arithmetic the floor cannot meet the target: saves every 30 to 60 seconds through an 8-hour day give 480 to 960 commits a day, about 10,000 to 21,000 a month over 22 working days, before the autosave adds about 10,500 more. So the quiet-coalescing window of design 6.4 is needed, and it goes into M3's planner (4.6, M2-D14). M2 records the number; the benchmark checks the budget, and fails over it, from M3 on, with the window. SC-44 therefore ends M2 partial (11.2).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-20. Whether the window is needed is decided from 9.2's start-up and memory curve (up to about 360,000 segments), not from the workload's arithmetic alone. From M3 on, the budget check runs through M3's planner (`internal/mirror` or the simulator), not through the engine alone: replayed straight into the engine, the benchmark counts about one segment per save and would fail every night.)*

### 9.4 Small-file commit cost (design 6.4's withdrawn claim, 11.4)

M2 measures the engine half of committing 10,000 small files to a real folder, with `BenchmarkSmallFileCommit` in `internal/engine`: vault files written and folder flushes per file, and time per file. The budget, 10,000 small files in at most 30 seconds on macOS, is SC-22, which is M3's; M2 records its numbers without claiming that row.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. The benchmark also reports the bytes read for dedup checks, which each commit now makes for every pack or segment it reuses (4.4).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-41. `BenchmarkSmallFileCommit` gains a large-file case: the gate hold for files of 1, 4 and 12 GiB.)*

### 9.5 Memory at 200,000 files

- **Budget.** Under 150 MiB steady state after unlock, measured after `debug.FreeOSMemory` (design 11.4 and its D1 notes). The design does not say which milestone measures it; the tree and the cache are M2's, so M2 does [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-38. `BenchmarkMemoryAt200k` measures the engine's heap without M3's table, so it fails above M2's share of the 150 MiB (150 MiB less M3's estimate and a margin; 3.7 sets the share), not above 150 MiB. M3's design measures the whole agent against 150 MiB again.)*
- **How.** A synthetic vault of 200,000 files and a year of commits, opened, then the heap is measured after garbage collection, with the inline-table cache full (5.7). `BenchmarkMemoryAt200k` in `internal/engine` reports it, like the other measurements a benchmark rather than a test (9.2).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. `BenchmarkMemoryAt200k` moves into slice 2's exit, so slices 4 and 5 do not build on an unmeasured layout.)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-14 and conditions LR-4, LR-14, LR-15, LR-21, LR-23 and LR-24. In the M2R-11 note above, read "`BenchmarkTreeMemoryAt200k` in `internal/tree`, the tree's part of `BenchmarkMemoryAt200k`," for "`BenchmarkMemoryAt200k`"; slice 4 keeps `BenchmarkMemoryAt200k` in `internal/engine` (layout section 8). Slice 2's benchmark counts the seen set as arithmetic until slice 4 measures it, and fails when live heap, less a baseline taken before the build, passes M2's share of 98 MiB less a margin sized from the memory it measures outside live heap (LR-21, LR-23). It samples each peak while it is alive, a spill's included (LR-4, LR-15), uses a workload whose figures agree with each other (LR-24), and also runs at 200,000 and 360,000 segments to report how memory grows with them (LR-14); the history benchmarks report time, bytes read and working sets. Before slice 4 the main session decides whether slice 4's limit with the inline-table cache full is 98 or 106 MiB, less the same margin either way (LR-21), and whether cut 2 of the layout's section 8 is the plan (LR-14). Which memory the 150 MiB budget counts goes to the owner as question 6 (13.2).)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: the owner's answer to question 6 (13.2) and the design's scale, applied to `BenchmarkTreeMemoryAt200k` in `internal/tree`, whose doc comment cites these figures. Its failing measure is now the one the owner chose: the memory the operating system shows for the process after it hands back what it no longer uses, read as Go's own count after `debug.FreeOSMemory` (`/memory/classes/total:bytes` less `/memory/classes/heap/released:bytes`), less the same count of a baseline taken before the tree is built, with the seen set (96 bytes per segment) and the layout's item 11 (1.5 MiB) added as arithmetic; the live heap is reported beside it. The limit stays 98 MiB less the margin of LR-21, and the peaks, sampled while they are alive (LR-15), are checked against it on the same measure. The cases that fail are the design's own scale: 200,000 files with one year of 100,000 segments (the main design's 6.4; 9.2 and M2-D48, the target point), at 0.5 and at 1.2 million versions, about 3 and 10 records to a segment (3.7), the year's 90,000 autosaves riding one to a segment as M3's quiet window would put them (LR-24). The cases that report, and fail on nothing, are LR-14's curve for the 1.2 million year: 120,000 segments (one device at its budget, 9.2), 200,000, and 360,000 (three devices at budget, M2-D48). Each case runs in a process of its own. Measured once on an Apple M4 Max with macOS 26.7.3 and Go 1.26.0 [measured], both failing cases are over: at 0.5 million versions M2 is 76.6 to 90.1 MiB at the steady points and at least 108.2 MiB at the session's peak, against a limit of 79.2 MiB; at 1.2 million, 84.4 to 103.5 MiB and at least 117.0 MiB, against 74.4 MiB (an earlier run of the same measuring code differed by up to 4.6 MiB). On that machine the figure macOS itself shows, the physical footprint in Activity Monitor, rose 0 to 15 MiB more than Go's count from the baseline to the steady points of one run of each case [measured].)*

*(Note beside the original, 2026-12-11, by an agent for the main Claude session: the measured number after the cuts of the layout's section 8 (its note of this date beside "Then the owner hears the measured number"), from `BenchmarkTreeMemoryAt200k` at commit `935eb3e`, two runs on an Apple M4 Max with macOS 26.7.3 and Go 1.26.0 [measured]. Two things differ from the note above. The seen set is counted at 48 bytes per segment, not 96: the main session's decision D2 of 2026-12-10 makes cut 2 slice 4's plan, which keeps the seen rows' hashes in the `seen/xx` files, 4.58 MiB less at 100,000 segments until slice 4 measures it. And the peaks are also sampled inside the tree, through condition LR-15's hook (the layout's note of this date beside LR-15). The limit is computed as before, 98 MiB less the most memory measured outside the live heap at a steady point of the case, and stays so while the owner decides whether that margin counts memory twice: 77.91 and 78.01 MiB at 0.5 million versions, 75.83 and 75.86 at 1.2 million (runs 1 and 2). M2 by the owner's measure, runs 1 and 2, at 0.5 million versions: 65.98 and 66.05 MiB after Open without the cache, 67.53 and 67.05 with it, 78.15 and 77.67 after the catch-up, 76.30 and 75.80 after the session, 75.19 and 74.76 after the spill; peaks of at least 49.99 and 49.91 MiB in the `Builder`'s `Add`, 69.79 and 70.07 in its `Finish`, 79.90 and 79.76 in the catch-up, 83.72 and 83.12 in the session and 78.42 and 78.01 in `Spill`. At 1.2 million, in the same order: 72.21 and 73.23, 73.15 and 73.47, 85.72 and 84.23, 83.34 and 86.15, 81.94 and 84.37; peaks 57.11 and 57.39, 75.64 and 76.93, 88.18 and 89.13, 92.53 and 93.27, 85.69 and 88.69. So both cases still fail. Over the limit at 0.5 million versions: the peaks of the catch-up, the session and `Spill` (in run 2 by less than 0.01 MiB) and, in run 1, the point after the catch-up; at 1.2 million: the points after the catch-up, the session and the spill, the peaks of the catch-up, the session and `Spill`, and in run 2 `Finish`'s. The worst, the session's peak at 1.2 million, is 16.70 and 17.41 MiB over. The two runs differ by up to 3.00 MiB in a checked figure (`Spill`'s peak at 1.2 million), their limits by at most 0.10 MiB and their live heap by at most 0.05. For the owner's question about the margin: against 98 MiB flat, every checked figure is under, the nearest being that session's peak, 5.47 and 4.73 MiB under; against 98 MiB less the baseline's process memory (7.79 to 8.38 MiB, so 89.62 to 90.21), every checked figure is under but that peak, which is 2.32 and 3.08 MiB over, the next nearest being the catch-up's peak at 1.2 million, 2.03 and 1.06 MiB under. The cases reported only pass 98 MiB on either reading: an older snapshot held through a 10,000-record arrival, 121.73 to 125.67 MiB, and a rebuild while the published snapshot is held, 135.39 to 144.35. By the live heap, M2 is 62.58 to 65.35 MiB at the steady points at 0.5 million versions and 67.51 to 69.68 at 1.2 million. On the segment curve, reported only, M2 at the steady points is 74.22 to 75.63 MiB at 120,000 segments, 80.98 to 81.55 at 200,000 and 95.04 to 110.00 at 360,000, where the seen set alone is 16.48 MiB [arithmetic]. The physical footprint macOS shows, read with footprint(1) in one more run through a scratch change that is not committed, rose 1.3 to 6.6 MiB more than Go's count from the baseline to the steady points of the two checked cases [measured once].)*

*(Note beside the original, 2026-12-11, by an agent for the main Claude session, the writer of the note above: read "their live heap by at most 0.05 MiB at the steady points and 0.13 MiB at the checked peaks (the `Builder`'s `Add` at 1.2 million)" for "their live heap by at most 0.05".)*

*(Note beside the original, 2026-12-11, by the main Claude session: the first run of `BenchmarkTreeMemoryAt200k` on Windows, at commit `d9f5327`, once, with `-benchtime 1x`, on a Windows test PC (AMD Ryzen 7 6800H, 16 logical processors, 11.7 GiB, Windows 11, whose memory pages are 4 KiB [recall]) [measured]. Both checked cases passed under the limit the notes above give, 98 MiB less the margin. At 0.5 million versions the margin was 10.81 MiB and the limit 87.19 MiB; the steady points came to 65.75 to 69.94 MiB, and the highest checked peak, the session's, to a floor of 76.87 MiB. At 1.2 million versions the margin was 11.96 MiB and the limit 86.04 MiB; the steady points came to 70.87 to 75.50 MiB, and the session's peak to a floor of 82.34 MiB. The tables hold the same MiB as on macOS; what differs is outside the live heap. After `debug.FreeOSMemory` the runtime still held 0.00 to 0.02 MiB of free heap at the checked steady points at 1.2 million versions on Windows, against 6.1 to 7.9 MiB in the two runs on an Apple M4 Max at the same commit, where the margin at 1.2 million was 21.82 and 22.89 MiB and the session's peak floor 91.32 and 91.76 MiB, over the limit. The likely cause is that the runtime hands memory back to macOS only in whole 16 KiB pages, so free 8 KiB runtime pages beside live ones stay counted [judgement]. Linux was not run. The three-device curve at 360,000 segments, reported only, reached 97.82 MiB at its steady points and a floor of 102.34 MiB at the session's peak on Windows. How the margin is counted was still before the owner when this was written.)*

### 9.6 Where the benchmarks run, and what happens when one fails

- The nightly CI job runs them on Linux (`.github/workflows/ci.yml`: "The nightly benchmark of design 11.4 joins this job when the benchmark exists"), and on the hosted macOS runner as well, since design 11.4 states the small-file budget for macOS and the owner's machines include Macs [judgement] (M2-D48). A run over a budget it checks fails the job; in M2 those are start-up and memory, and from M3 the segment budget (9.3). Hosted runners are noisy, so CI's limits carry a margin, and each milestone records one reference run on a named machine, as spike (c) did [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-40. The nightly fuzz job already runs 21 targets of 10 minutes each under a 180-minute timeout, and M2 adds three more. So the benchmarks get their own nightly job per system, with timeouts that fit their estimated run times, and the nightly fuzz run is split (for example a matrix over `ci/fuzz-targets.txt`) so each part fits its timeout. The change that adds them states each benchmark's estimated run time and the fuzz totals (24 targets: 12 minutes per change, 240 minutes nightly).)*
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: the fuzz half of condition M2R-40 is built, with a fix to the per-change race run, after the slice 2 review (findings docs/nightly-fuzz-overruns-timeout and docs/race-step-exceeds-go-test-timeout). In `.github/workflows/ci.yml` the nightly job `fuzz-nightly` is now a matrix of three shards that run side by side, each with a 150-minute limit, and `ci/fuzz.sh` takes a shard number and a count. Target k of `ci/fuzz-targets.txt`, counting from 0, is in shard k % 3 + 1, and a shard runs its targets from the end of the list back, so `FuzzMerge`, `FuzzCacheDecode` and state's `FuzzDecode`, the newest, each run first in their shard. A shard goes on after a target fails, then fails and names it. A shard of 8 targets is estimated at about 81 minutes, against about 241 for the old single job [judgement: 10 minutes and about 2 seconds per target, the 2 seconds being the per-change smoke's overhead per target in CI]. The per-change smoke still runs every target for 30 seconds in list order, and now checks every listed target before the first run. The race detector moved from the Linux test job into a job of its own, on Linux with the newest Go, with `-timeout 45m` for each test binary in place of go test's default of 10 minutes, under a 60-minute job limit. `internal/tree`'s tests took 245 seconds under the race detector on an Apple M4 Max at commit `6541bd6`, and under the race detector CI ran M1's engine and format tests 3.2 and 5.4 times slower than that machine at commit `aad2637` [measured once each], so 13 to 22 minutes are expected on a hosted runner [judgement]. The test jobs keep their 30-minute limit, for about 15 minutes with the newest Go [judgement]. The workflow's comment quoted in the bullet above now says the benchmarks get nightly jobs of their own, as the M2R-40 note says; they come with slice 8 (12). These times are estimates until a CI run measures them, and one measured run belongs beside this section when it exists.)*
- **Start-up over budget:** profile, then (in order) parallel reads, a cheaper cache format, and fewer files per refresh. If it still fails, M2 reports the measured bound to the owner, and the design's checkpoints (M8) are the remedy across devices (6.6).
- **Segment budget:** missed by construction without the quiet window, which M3 adds (9.3).
- **Memory over budget:** keep the history of non-head versions in the cache file and read it on demand, keep fewer indexes, and look at M3's state table, which shares the budget. The owner hears the measured number either way.
  *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-1 and L-14. The first remedy above is now slice 2's layout, with the history in a file of its own, not in the cache file (3.7). If the benchmark is still over, the cuts follow the layout's section 8 in order: the heads' chunk lists to the history file, the seen set's hashes back to the `seen/xx` files, deleted nodes out of memory, a smaller overlay, and the heads' modified times to the history file; then the owner hears the measured number.)*

## 10. Specification decisions 26 and 27

### 10.1 Decision 26: links and letter case of `keys/`, `packs/` and `log/`

**Recommendation: exact names, never links.** Every reader and writer finds the three folders only by their exact lower-case names in the vault folder's own listing, and only as folders that are not links. So every device and `doctor` give the same answer. Today `doctor` already matches exactly and refuses links, while `store.Folder` follows a link and, on a disk that ignores letter case, reads `KEYS/` as `keys/` (M1 adversarial record, open item 2). The cost: a vault whose folder became `KEYS/`, or whose `packs/` was replaced by a link, is refused with a reason instead of read. No sync client is known to change a folder's letter case [recall].

Rule text to add, as proposed F-198:

- **F-198** A reader finds `keys/`, `packs/` and `log/` only as entries of the vault folder whose names are exactly `keys`, `packs` and `log`, byte for byte, and that are folders and not links (a symbolic link, a junction or another name surrogate). An entry whose name differs only in letter case, or that is a link, is not that folder, and `doctor` lists it. A writer never creates a file in such an entry, and refuses to write when one stands where a folder it needs would be (F-011, F-017).

`store.Folder` changes with it: it reads the vault folder's entries once per listing, uses a folder only when the exact name is present as a folder that is not a link, and `PutNew` returns a new error, `store.ErrLayout`, instead of writing into an entry that breaks the rule. The engine turns that into `ErrLayout` at `Open` (5.2 step 1) and `StopLayout` for `Commit` (4.2), so the person is told why, rather than shown a vault that waits for ever. Tests, each red first: `KEYS/` on a case-insensitive disk lists as empty and makes `PutNew` refuse; a link in place of `packs/` is not followed; `Open` names the entry (`TestOpenRefusesLayout`, 11.6). Shard folders keep F-017's rule.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-31. `store.ErrLayout`, `ErrLayout` and `StopLayout` apply only when the exact folder is absent and a variant or link stands in its place; a test puts both `keys/` and `Keys/` on a case-sensitive disk and expects a normal open.)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding notes/f198-non-folder-errlayout. They also apply when an entry of the exact name that is not a folder, such as a file named `log`, stands in the folder's place: read "a variant, a link or an entry of the exact name that is not a folder" for "a variant or link" in the M2R-31 note above. The specification's F-198, as draft 5 writes it, names this case beside the two of the rule text proposed above. In `store.Folder`, `CheckLayout` and `PutNew` give `ErrLayout` for it, and `List` of that kind gives an error, where a link or a case variant lists as empty (slice 1).)*

### 10.2 Decision 27: names that systems write into folders

**Recommendation: skip exactly these names.** Readers skip a file named `Icon` followed by a carriage return (macOS writes it for a custom folder icon), and `desktop.ini` and `Thumbs.db` in any ASCII letter case (Windows writes them), inside `keys/` and the shard folders, and `doctor` lists each as a note that needs no attention. Today one of them in `keys/` makes `doctor` report damage and blocks F-186's refusal. Skipping them widens what readers ignore, which the specification says needs the owner's decision, so this is owner question 4 (section 13). The risk is small: someone who can name a vault file `desktop.ini` can also delete it.

Rule text, added only if the owner agrees, as the next free number after section 11.1's rules (so it does not shift them):

- **F-236** A reader skips a file named exactly `Icon` followed by the byte 0x0D, and a file whose name is `desktop.ini` or `thumbs.db` compared without regard to ASCII letter case, in `keys/` and in every shard folder: such a file is never read as a vault object. `doctor` lists each one as a note.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-27. Specification decision 24 (how Windows cloud-file placeholders list) also bears on M2: the sentinel's grace for placeholders (5.6, M2-D18) holds only if they list as regular files. It is listed here beside decisions 26 and 27; until it is settled, 13.1 states the risk.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: the owner agreed on 2026-12-09 (13.2, question 4, in "yes to all six"). F-236 is now in the specification's draft 6 with the rule text above, in its section 1 after F-017, which is amended to name it, and decision 27 is decided. It is built in `internal/store`: `Folder.List` never lists such a file in `keys/` or a shard folder, and `Inspect` (`doctor`) lists each as a note with the verdict "system", which needs no attention; it neither reads nor counts the file, so such a file changes neither `doctor`'s exit code nor F-186's refusal. Read as the rule's words say: `Icon` and a carriage return byte for byte, and the other two with only the letters A to Z folded, so a name that Unicode case folding alone makes equal, such as one with a long s (U+017F), is read by content (F-019); and only in `keys/` and the shard folders, so these names in the vault folder itself, or directly inside `packs/` or `log/`, are still listed as not part of the layout and need attention. Only a regular file is skipped, the only kind a reader considers (F-017) [judgement]. Tests, each seen red first: `TestListSkipsSystemFiles`, `TestInspectListsSystemFiles`, and `TestSkipsIconFile` on Unix, since Windows refuses a carriage return in a name [recall]. The independent decoder (`internal/specdecoder`) does not skip these names yet; no golden vault holds one.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: F-236's places now follow question 4's own words (13.2), which named `keys/`, `packs/` and `log/`. The rule also names files directly inside `packs/` and `log/`, so `doctor` lists such a file as a note that needs no attention, where the note above says it is still listed as not part of the layout. Readers considered no file there before (F-017), so nothing else changes. In the vault folder itself, which the question did not name, such a file still needs attention. The independent decoder now skips these names too, where the note above says it does not yet: `TestSkipsSystemFiles`, and `TestSkipsIconFile` on Unix, in `internal/specdecoder`, plant them in copies of the golden vault `vault-small`. `TestInspectListsSystemFiles` and `TestSkipsIconFile` in `internal/store` check the new places. Each of the four was seen red first. `TestSystemNamesSkipOnlyFiles` (Unix) now checks the note above's judgement that only a regular file is skipped: a symbolic link of these names is listed as before and needs attention. It passed when written, the code being there already, and went red with the regular-file test dropped from either of `doctor`'s two walks.)*

## 11. Test plan

Every test is written red first, then green, and its doc comment ends with a "Break it by" line (CONTRIBUTING.md). Engine tests cite rules, since `internal/engine` implements the specification (`ruleSpecPackages`); tree and state tests cite rules where one applies.

### 11.1 Rules M2 adds to the specification

The engine's tests of the commit path, the hold and the sentinel need rules to cite, and an independent reader needs numbered rules to show the same tree (design goal G6, claim C13). M2 therefore adds these rules. The first change adds them all with a line each in `ci/rules-later.txt` naming M2, and each slice removes the lines its tests cover. The specification change also amends F-102, F-176 and F-185 to point to them, and adds notes beside F-096, F-114 and F-165 for M2-D63 and M2-D32, with change-log lines. The merge rests on the specification's open decisions 8, 17, 18 and 30, so that change asks the main session to accept them and records the acceptance (M2-D1, M2-D2). The wording below is a summary; the specification change writes the final text.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. No notes beside F-096 and F-114 are added: dedup now checks F-096 and F-114 as written (4.4, M2-D63).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-35. The specification change also adds notes beside F-054 and F-156: writing back the exact bytes of a key file this device authenticated is not a new key file, so F-054's "one more than the highest fileGen" does not apply, and it is not sealed again, so F-156's re-seal does not apply (when the name is taken, 7.7 step 2 writes it under another name, M2R-6).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-43. The specification change also writes the notes beside F-008 and F-036 (M2-D31) and beside specification section 11 (M2-D15); it writes every specification note that section 14 proposes.)*

| Proposed | Rule, in short | Source |
|---|---|---|
| F-198 | `keys/`, `packs/`, `log/`: exact names, never links | decision 26 (10.1) |
| F-199 | put, move and delete records are versions; equal ids are one version; unknown optional kinds ignored | design 6.1 principle 4, 7.1; 3.3 step 1 |
| F-200 | a base counts only for its own node; a refused base counts as its own bases | 7.1, R7-16; step 2 |
| F-201 | heads | 7.1; step 4 |
| F-202 | a move inherits from its base through moves; invalid and waiting moves | 6.5, spec decision 18; step 3 |
| F-203 | discards: apply, wait, inert; never remove every live head (void); a version naming every live head resolves a void node | 6.5, J5, 7.1; step 5 |
| F-204 | group key | 7.1; step 6 |
| F-205 | order, representative, winner, conflict heads; folders show only the winner | 7.1, J5; step 6 |
| F-206 | deleted; a folder kept for its children, as an ancestor of a live node | 7.1, 7.2.1; step 7 |
| F-207 | parents: root; self or a file, live or deleted; no version or a kind not yet known (orphan) | 6.5; step 8 |
| F-208 | cycles: the latest edge of each cycle is not used | 6.5, 7.1; step 8 |
| F-209 | names in one folder: order and suffix | 6.5; step 9 |
| F-210 | `Recovered`: derived, never written, its own name on collision | 6.5; step 8 |
| F-211 | the tree listing of a golden vault | 6.9, C13; 3.4 |
| F-212 | `keys/` before any segment in each refresh | R7-4 |
| F-213 | current keys; supersession is permanent | 8.5 R7-6, F-167; 7.2 |
| F-214 | retired keys; a current key is never retired; retirement kept | 8.5, R7-5; 7.2 |
| F-215 | counting blocks: those a not superseded key file of a current key carries; counting runs | R7-6; 7.2 |
| F-216 | the walk of a run | 8.5 correction; 7.3 |
| F-217 | waiting under a retired key | 8.5, R7-3, R7-18; 7.3 |
| F-218 | refused; the facts kept; never deleted | 8.5, R7-22; 7.3, 7.5 |
| F-219 | judged again when the inputs change; a merged segment that is refused leaves without counting as missing | 8.5 "The other order"; 7.3 |
| F-220 | the merge hold: its triggers (a key file still arriving included), Locked while it lasts, its end at unlock or set-aside, a vanished trigger included | 8.5 correction, R7-4, R7-10, RC-4; 7.6 |
| F-221 | the current key generation | 5.2, Condition 7; 7.1 |
| F-222 | the seen set and report-only | 6.6, Condition 1; 5.6 |
| F-223 | an older vault; a key file not delivered counts as present for 24 hours only | 5.6, T7; 7.1 |
| F-224 | Locked by a higher key generation, and while the hold lasts | 5.2, 8.5, Condition 7; 7.1 |
| F-225 | set aside | 7.5, addendum 2; 7.7 |
| F-226 | accepting the folder: a current key's lost key file written back first; vanished triggers set aside; what damaged state rebuilds | 7.5, R7-5; 7.7 |
| F-227 | packs before the segment, found at full size | 5.6; 4.9 |
| F-228 | own segments, with their versions, recorded first; a fresh tag on any admitted own-tag segment not sealed here | 6.6, R7-1, F-102; 4.8, 4.9 |
| F-229 | no write against a stale view | 5.2, C2; 4.2 |
| F-230 | a new version names its base's whole group | 7.1; 4.2 |
| F-231 | the batching floor | 6.4; 4.6 |
| F-232 | one commit is one segment; too large is refused before anything is written | 6.5; 4.6 |
| F-233 | withholding is warn-only | 6.6, C7; 5.6 |
| F-234 | the body fields of a newer-format segment serve the filter; its records are never merged | F-036, F-185; 5.5.1 |
| F-235 | a segment the filter refused still supplies inline chunks to accepted records | F-176; 5.7 |
| F-236 | system-written names skipped (only if the owner agrees) | decision 27 (10.2) |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. Proposed F-205, F-206 and F-207 follow 3.3 steps 6 to 8 as corrected: the kept-for-children walk starts from every kept group's representative, and a conflict copy's own placement follows step 8's cases.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-3. Proposed F-230 gains the sentence of 4.2: a move keeps one base and is written with a discard of each other member of its base's group, and a discard of a group member is one discard per member.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. Proposed F-203 gains the sentence: when every copy of a node is gone, the version that names every head is a delete.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. Proposed F-220 and F-225 gain the lapse rule of 7.6 End.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-8. Proposed F-216 gains the wording of 7.3: a walk continues through a segment recorded with its chain fields in `seen` or `refused`.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. Proposed F-219 gains the same wording: a merged segment that becomes waiting leaves like a refused one, and merges again if accepted.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-14. Proposed F-215 and F-220 gain the wording of 7.6 Effect: a block first recorded during the hold does not count until the hold ends.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: the table's row for F-236 says "only if the owner agrees". The owner agreed on 2026-12-09 (13.2, question 4, in "yes to all six"), and F-236 is built: it is in the specification's draft 6, and `store.Folder`'s listing, `doctor` and the independent decoder follow it, in the places the question named, `keys/`, `packs/` and `log/` (the notes beside 10.2).)*

Adding F-211 changes the vector set (F-149) and the independent decoder's output (F-153, F-180): each golden vault gains `expected-tree.txt`, written by `make vectors` from the reference merge, and `internal/specdecoder` renders the same tree from the records alone, written from the rules without importing `internal/tree` (M2-D1). In `vault-conflict`, the desk's version `6e19689b...`, written at `0x18ecf8299b7d1a00`, holds the plain name over the phone's `e1b18a00...`, written at `0x18ecf828e8acbc00` (its `expected.txt`).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-37. Step 9 groups names by `names.CollisionKey`, which no rule of the specification defines, and F-153 forbids the independent decoder to import `names`. So the specification change defines the collision key in its own words, in F-209 or a rule of its own, and adds a vault vector whose records include names that collide, a discard, a folder kept for a child and a cycle, so the decoder's tree checks F-203 to F-210 independently.)*

### 11.2 Scenarios

Red first means: each test below is written before the code it checks, and fails then for the right reason (a missing behaviour, not a compile error). Once the code exists, the "Break it by" change makes it fail again, and the pull request shows both reds and the green. Each test names its row ("Scenario: SC-nn" or "(partial)"), and the change that adds a row's first test marks the row partial or built.

| Row | Situation | Test | Runs on | Status at M2 exit | Break it by |
|---|---|---|---|---|---|
| SC-01 | two devices edit one file | `internal/sim TestSimTwoDevicesEditOneFile` | simulator | partial: conflict-copy names are M3's, and so is what the device whose edit lost shows at the plain name (a plan row M3 owes, 1.4) | choose the winner by the smaller (written time, version id) |
| SC-02 | delete against edit | `internal/sim TestSimDeleteAgainstEdit` | simulator | built | let a delete beat every head of its node |
| SC-03 | cloned device tag | `internal/sim TestSimClonedDeviceTag` | simulator | built | adopt a fresh tag only for sequence numbers at or above the next one |
| SC-04 | below-floor key file is not recorded | `internal/engine TestBelowFloorKeyFileNotRecorded` | unit | built | record marks from `KeyFile.Unverified` |
| SC-05 | segment before its pack | `internal/sim TestSimSegmentBeforePack` | simulator | built | class a missing pack as malformed |
| SC-06 | truncated pack | `internal/sim TestSimTruncatedPack` | simulator | built | class a short frame from an unchecked pack as malformed |
| SC-07 | conflicted-copy name | `internal/sim TestSimConflictedCopyName` | simulator | built | skip files whose names do not fit their pattern |
| SC-08 | empty placeholder | `internal/sim TestSimEmptyPlaceholder` | simulator | built | report a file that is not delivered at once |
| SC-09 | duplicate delivery | `internal/sim TestSimDuplicateDelivery`; `internal/tree TestMergeDuplicates` | simulator; unit | built | for the simulator test, which also removes the first copy once the second has arrived: key the seen set by file name instead of object id, so the vault turns report-only although a copy remains; for the tree test, which feeds one record in two segments (a re-sealed commit, 4.9): key versions by segment and index instead of version id |
| SC-15 | crash between pack and segment | `internal/engine TestCommitCrashBetweenPackAndSegment` | real files | built | write the segment before its packs |
| SC-16 | lost local state (engine half) | `internal/engine TestLostStateRejoin` | real files | partial: the mirror half is M3's | keep the old tag after state loss |
| SC-17 | older folder served | `internal/sim TestSimOlderFolderServed` | simulator | partial: the untouched mirror is M3's | skip the sentinel comparison |
| SC-23 | folder cycle by concurrent moves | `internal/sim TestSimFolderCycle`; `internal/tree TestMergeCycles` | simulator; unit | built | skip the cycle pass |
| SC-24 | rename on one device, edit on another | `internal/sim TestSimRenameAndEdit` | simulator | built, under decision 15 | let a move's new placement apply to the concurrent edit, so one file shows instead of two |
| SC-27 | half-delivered view | `internal/sim TestSimHalfDeliveredView`; `internal/tree TestDescendsNeedsEveryRecord` | simulator; unit | partial: the plan's rows 13 to 15 are M3's | let `Descends` skip absent versions |
| SC-28 | dropped seen segment | `internal/sim TestSimDroppedSeenSegment` | simulator | partial: the untouched mirror is M3's | skip the missing-segment check |
| SC-35 | planted key file, set aside, hold ends | `internal/engine TestPlantedKeyFileSetAside` | real files | built | let the hold ignore set-aside, or record the planted header |
| SC-44 | a year of heavy use | `internal/engine BenchmarkStartupWithCache`; `internal/engine BenchmarkSegmentBudgetMonth` | real files | partial: start-up is checked; the segment budget is missed by construction until M3's quiet window (9.3) | rebuild the tree at every start (the start-up benchmark then decrypts segments and fails) |
| new SC-45 | a device commits from a stale view (design 10: blind overwrite, C2) | `internal/engine TestCommitStale` | unit | built | skip the head-set comparison |
| new SC-46 | the winner of a conflict is saved again before the copy is resolved (design 10, C4) | `internal/tree TestLoserStaysHeadAfterWinnerEdit` | unit | built | let a version naming the winner also end the losing head |
| new SC-47 | devices' clocks disagree (design 10: no clock decides data) | `internal/tree TestMergeClockChangesOnlyNames` | unit | built | let a clock comparison decide which heads are kept |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-44. SC-15 is partial at M2's exit, not built: its expected result ends with the local base updated only when the commit succeeds, which is M3's mirror state. SC-16's expected result describes only mirror behaviour, so `TestLostStateRejoin` (a fresh tag after state loss) cites proposed F-228 instead of SC-16 [the first of the skeptic's two options].)*

The change that marks SC-03, SC-06 and SC-08 built also updates their expected results, which M2 words differently: SC-03's fresh tag follows an own-tag segment this device did not seal at any sequence number, not only at N or more (M2-D16, with the notes beside design 6.6 and F-102); in SC-06 and SC-08, offline `doctor` lists the file at once as "not delivered yet" (F-018), and the device reports it after 24 hours (F-188, M2-D44).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-19. SC-17 joins this list: its expected result says a changed seen segment makes planning report-only, while M2 waits 24 hours for one that is present but not delivered (5.6). The change that marks SC-17 also adds a sentinel test with a truncated seen segment at 23 and at 24 hours. The 24-hour grace goes to the owner as question 5 (13.2); if the owner says no, M2 follows design 6.6: report-only at once.)*

The new rows SC-45 to SC-47 come from design 11.3, "Review P0 scenarios ... are added in M2", read through design section 10's list, since the review that names the P0 findings is not in this repository [judgement]. SC-12 and SC-42 stay M3's rows; M2's tree tests of collision suffixes and the orphan hold cite rules F-207 and F-209, not those rows, which stay planned (M2-D40).

### 11.3 Rules from `ci/rules-later.txt`, F-084 and F-164

| Rule | Test | What it shows |
|---|---|---|
| F-081 | `internal/engine TestAnchorsOnlyFromAuthenticated` | a forged higher header is not recorded; a real password change is; a superseded file never raises the marks |
| F-082 | `internal/engine TestLockedByUnreadableNewerKeyFile` | Commit writes nothing (a recording store sees no `PutNew`); reads go on; nothing recorded |
| F-084 | `internal/engine TestCreateRefusesNonEmptyKeys` | `Create` refuses a `keys/` with a considered file; a dot file does not count |
| F-096 | `internal/engine TestDedupVerifiesPack` | each failing condition (missing, truncated, footer changed, offset different, other key) stores the chunk again; all holding reuses it |
| F-109 | `internal/engine TestInlineOrPack` | exactly 1 MiB inline; 1 MiB + 1 to a pack; 4,097 one-byte chunks to packs; one chunk shared by two files is one inline entry |
| F-114 | `internal/engine TestDedupVerifiesInlineSegment` | as F-096, for location 0x03 |
| F-162 | `internal/engine TestMisnamedRefusalByObjectID` | a misnamed truncated copy is refused, then read again once its bytes change, and also at the next full listing when they change at the same size and modification time |
| F-164 | `internal/engine TestOpenRefusesOtherBuildVault` | `Open` gives `ErrOtherBuild` when every key file is of another minor and none was authenticated before; with a stored copy authenticated before, it opens read-only and F-165 stops writes |
| F-165 | `internal/engine TestOtherBuildKeyFileStopsWrites` | Commit refuses; reads go on; set-aside resumes writes |
| F-171 | `internal/engine TestForeignVaultKeyFilesIgnored` | a key file of another vault with huge numbers causes no Locked, no hold, no record |
| F-185 | `internal/engine TestAcceptanceFilterRunsFirst` | a refused old-key segment with a must-understand record, or this device's tag, leaves the vault writable and the tag unchanged |
| F-187 | `internal/engine TestWaitingForKey` | a segment and a pack under an unknown key wait, then merge and read after unlock |
| F-188 | `internal/engine TestNotDeliveredReportedAfter24h` | nothing at 23 hours, reported at 24, with a fake clock |
| F-189 | `internal/engine TestEffectiveMinWriter` | a key file with `minWriter` 2 stops writes; the record-level maximum is tested on the pure function |
| F-197 | `internal/engine TestSeenListNewestMerged` | with B's 1 to 12 merged and B's 13 refused, the next seen-list entry for B is 12 |

### 11.4 Property tests of the merge

Generators build record sets over a small universe of nodes, so that bases, moves, discards, cycles and collisions occur often: puts, moves, deletes and discards with random bases, some naming absent or refused versions, random written times, names drawn from a list that includes case and NFC/NFD variants which fold alike under Unicode 15 and 17.

| Test | Property |
|---|---|
| `TestMergePermutations` | any order and any duplication give byte-equal `Canonical()` (design 6.1 principle 4, C4) |
| `TestMergeIncrementalEqualsFresh` | merging a random partition step by step equals a fresh merge |
| `TestMergeRemovalEqualsFresh` | merging S and R, then removing R, equals a fresh merge of S |
| `TestMergeNothingDropped` | every kept live head of every node is rendered (plain name, conflict head, folder winner or `Recovered`) or reported waiting; folder losers are in the history (design 7.1, 11.4) |
| `TestMergeClockChangesOnlyNames` | changing every written time may change which group wins, which collision member keeps its name and which cycle edge goes unused, never which versions are kept or rendered (design 7.1, section 10) |
| `TestMergeCacheRoundTrip` | encoding, decoding and merging more equals merging everything (6.2) |
| `TestMergeGoldenVaults` | the three golden vaults give their `expected-tree.txt` |

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. `TestMergeNothingDropped` also checks that the folder each conflict head renders in is itself rendered.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session, integrating slice 2: read "the four golden vaults" for "the three golden vaults". Condition M2R-37's vault vector, `vault-merge`, joined `vault-small`, `vault-conflict` and `vault-replaced-key` in slice 2 (specification F-153 and section 9); `TestMergeGoldenVaults` checks all four, and `TestMergeGoldenVaultsAsDesigned` checks each against a tree written by hand from what its generator writes.)*

Design 11.2 asks that "truncations of record sets must give identical trees", which cannot hold, since a truncated set is a different set. The property used instead: for any set S, truncated or arbitrary, the merge never panics and stays within its allocation bound, and every permutation, duplication and partition of S, and S with R added then removed, gives the tree of a fresh merge of S (M2-D39).

### 11.5 Fuzz targets

Each is listed in `ci/fuzz-targets.txt` and runs 30 seconds per change and 10 minutes nightly (design 11.2).

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-40. With three new targets, fuzzing takes 12 minutes per change and 240 minutes nightly; the nightly run is split as 9.6 now says.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: the split is built (9.6, the note of this date). The nightly run is three shards of 8 targets that run side by side, about 81 minutes each under a 150-minute limit [judgement], and the three targets below each run first in their shard. The per-change smoke still runs all 24 targets for 30 seconds each, about 13 minutes on a hosted runner [judgement; at commit `aad2637` its 21 targets took 11 to 12 minutes on each system in CI].)*

- `./internal/tree FuzzMerge`: the fuzzer's bytes become a record set and a permutation of it. No panic; allocation within 16 times the input plus a fixed amount for the first pages and indexes (3.6 cuts tables into pages of 1,024 rows, so even a one-record input allocates whole pages) [judgement, after F-160]; the permuted merge equals the plain one.
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: FuzzMerge's record sets hold at most 64 records, where the fixed amount decides. The 16-times bound is also checked where the multiple decides, by `TestMergeAllocationBound` in `internal/tree` (commit `4abbda6`): FuzzMerge's record sets decoded at 1,024 to 8,192 records, merged in one call and in steps, and a small year of the memory benchmark's workload, 9,730 versions, merged in one call and a segment at a time. The largest allocation beyond the fixed amount was 9.7 times the records' size on the record sets and 10.0 on the workload's one call; under the race detector, 11.3 and 11.1 [measured once each by this agent at commit `05970f0`, Apple M4 Max, Go 1.26.0].)*
  *(Note beside the original, 2026-12-11, by an agent for the main Claude session: finding equivalence/deep-chain-quadratic of slice 2's review. One merge of a chain of n nested folders allocated as n times n, for the visited sets of its walks: 24.5 MB at 1,024 folders against a bound of 3.2 MB, and 1,421 MiB at 8,000 [measured on commit `5fdb828`, Apple M4 Max, Go 1.26.0]. It now allocates in proportion to n, within the bound at 1,024 folders, which `TestPlacementWalksChainsOnce` checks. The bound is still passed by a merge in one call of several thousand folders that each hold one child, nested or not: at 8,000 folders, 22.4 times the records' size for a chain and 19.0 for folders that each hold a file, where commit `5fdb828` gave 18.6 for the latter [measured once each]. That comes from what the merge derives and names for each folder, not from the walks; `TestMergeAllocationBound`'s sets hold no such shape, and whether the bound or that allocation should change is for the owner.)*
  *(Note beside the original, 2026-12-11, by an agent for the main Claude session: a correction to the note above of this date, from finding investigate/alloc-bound-folder-merges of the review of commit `d9f5327`. Folders pass the bound with no child, and the cost is not what the merge names [measured by the investigation at commit `d9f5327`, Apple M4 Max, Go 1.26.0]: one merge of 8,000 empty folders in the root allocated 23.1 times the records' size, 19.4 beyond the fixed amount; a memory profile of it put about 1.6 KB of allocation on each record, of which the stored names and their collision keys were about 2%; and a merge of 8,000 files in the root allocated about as much for each record, whose larger records (about 117 bytes, against 68 to 72 for a folder's) kept it within the bound, at 15.2 times. The cost was the merge's own, per node and per row: a new derivation and a new array of step 6's members for each node, a map of a slice per node to group the new records, a map of names made even for a new node, and lists and sets that grew by copying. A merge now groups its new records by sorting them, derives every node into one derivation that it reuses, as it reuses one working set, and lets a large node's go once the node is stored; it makes the map of names at the first name, and its lists and sets with the room they need, in the change that adds this note. `TestMergeAllocationBound` now also merges in one call a chain of 8,192 nested folders, 8,192 empty folders in the root and 4,096 folders that each hold a file: 21.5, 19.7 and 16.8 times the records' size beyond the fixed amount at commit `8b4b230`, and now 7.8, 8.1 and 7.0, or 9.1, 9.4 and 8.0 under the race detector [measured by this agent, five runs and one under the race detector, Apple M4 Max, Go 1.26.0]. At 64,000 nodes, the investigation's scratch test, which counts the empty snapshot's first pages too, now gives 10.7 for a chain, 11.1 for empty folders and 9.3 for folders that each hold a file [measured once each by this agent]. `TestMergeDerivesEachNodeAfresh` checks that nothing derived of one node reaches the next. The bound and its fixed amount are unchanged; whether 16 times stays the bound is still for the owner.)*
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: finding oracle-alloc/held-omits-long-lists (NOTE) of the skeptic's check of commits `cd01346` to `4a505ee`. "Lets a large node's go once the node is stored" held only for what the derivation's estimate of its own memory, `derived.held`, counted, and it left out the lists of counted bases that step 2 keeps for each version whose bases go through refused versions: a node of 1,500 puts naming a chain of refused versions kept 4.8 MB of them, estimated at 72,160 bytes, until the next node's derivation or the end of `Merge` [measured by the check, and again by this agent at commit `f3de450`]. The estimate now counts those lists, so that node's derivation goes once it is stored, which `TestMergeLetsALargeDerivationGo` now checks. The node's own slow path still holds the lists while it derives it, so the highest memory such a merge reaches is not lowered [judgement].)*
- `./internal/tree FuzzCacheDecode`: arbitrary cache bytes. A typed error or a snapshot, never a panic, and no allocation sized by a length it has not checked. `Decode` checks the snapshot's own consistency before it returns it (every row number in range, every count matching its table), and the target then runs every query over what it got, so a snapshot that decodes but would make a later query panic is caught.
  *(Note beside the original, 2026-12-11, by an agent for the main Claude session: findings hostile/cache-folder-hash-unchecked and hostile/cache-rparent-unchecked of slice 2's review. The target runs every query but no merge on what decodes, and two kinds of cache that made the next merge panic decoded (the notes of this date beside section 7 of `docs/design-m2-tree-layout.md`). A further target, `./internal/tree FuzzMergeAfterDecode`, decodes the fuzzer's cache bytes over the store image of one of seven record sets and, whatever decodes, merges into it up to eight steps of moves, deletes, puts, spills and removals, then runs every query. It requires no panic and no input running for a minute; a merge failing only with `ErrStore`; after the decode and after each step, queries that agree with each other and the placement the full placement gives; a result that encodes to a cache that decodes; and, for a cache that holds all the set's own cache holds but for what steps 7 to 9 derive, that it is that cache, and that its merges answer every query as the fresh merge does. It cannot ask the last of every cache whose tree listing (F-211) is the set's, since a cache may change what memory keeps of the history, a pending name for one, which `Decode` cannot check without the store. Its signal is the planted bug of `FuzzCacheDecode`, which it decodes through; with each of the two fixes undone in a scratch copy it found the bug from its seeds within 9 and 24 seconds [measured once each, Apple M4 Max, 14 workers]. It is the 25th target: the per-change smoke takes about 30 seconds more, and nightly shard 1 runs nine targets, about 10 minutes more [judgement].)*
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: findings cache/planted-decode-copy-unguarded and cache/fuzzmergeafterdecode-slow-path-only of the review of commit `d9f5327`, beside the note above. The bug planted for both targets was a hand copy of `Decode` without its check of the folder index, which nothing in CI built: it drifted from `Decode` for four commits, so that every seed of `FuzzMergeAfterDecode` failed on the copy, not on the plant. The tag `cloudcrypt_plant_cache_bug` now sets a test-only switch, `plantCacheBug`, that the check reads, so the planted build is `Decode` without that one check, the `Decode` of each target's round trip included; and a step of CI's Linux job with the newest Go runs the seed corpora of `internal/tree`'s fuzz targets in both planted builds, which pass by design, so a plant that no longer builds or that breaks a seed fails it. Runs of 30 seconds, each from an empty fuzz cache with `-parallel=4` and `-fuzzminimizetime=1s`, found the plant in 8 of 10 runs of `FuzzCacheDecode`, at 2 to 24 seconds, each through `List` panicking on a folder entry that names a node row out of range, since its round trip now decodes a wrong hash too; and in 9 of 10 runs of `FuzzMergeAfterDecode`, at 1 to 11 seconds, right after `Decode` [measured on 2026-12-11 and 2026-12-12, Apple M4 Max, Go 1.26.0, with the machine's load average 20 to 29 from other work; the tenth run of the first target ended at 30 seconds with the fuzzer's "context deadline exceeded" and no failing input]. `FuzzMergeAfterDecode` was the target that kept a cache's history in view, but every set's cache had a saturated Bloom filter and no overlay block, so that no seed took the fast path before a spill and the class of finding cache/decode-accepts-heads-in-removed-segment was out of its reach. It now has an eighth set, set 4's records merged eight at a time with a segment then removed, whose cache keeps its overlay blocks and its own filter (23 KB); seed plans that begin with a spill, which builds the saturated filters again; steps that discard a head or a version not yet arrived, that refuse a segment (it leaves the set and its versions join the refused-version map) and that change the release set; and two checks after each step: a merge's `Changes` against the nodes whose rendering changed, as the API defines a rendering, and nothing naming the overlay a spill emptied. Its 48 seeds take the fast path 10 times before any spill and 74 times after a spill that begins a plan, where its 21 seeds took it none before a spill (`TestMergeAfterDecodeSeedsReachTheFastPath`); one bit of the eighth set's cache gives the class of that finding, which `Decode` now refuses and which the target, had `Decode` accepted it, finds at a plan's first spill (`TestMergeAfterDecodeReachesARemovedSegment`). Run unplanted for 120 seconds with 14 workers it found nothing [measured once].)*
  *(Note beside the original, 2026-12-12, by an agent for the main Claude session: the planted signals measured again, beside the note above, which commit `663e59e` added. At commit `2c727ee`, the end of that round of fixes, ten runs per target, one at a time, each of 30 seconds from an empty fuzz cache with `-parallel=4` and `-fuzzminimizetime=1s`, found the cache plant in 9 of 10 runs of `FuzzCacheDecode`, at 2 to 29 seconds, each time `List` panicking on a folder entry that names a node row out of range, and in 10 of 10 runs of `FuzzMergeAfterDecode`, at 1 to 27 seconds, each time `Stat` missing a node that shows, right after `Decode`; and the tree plant in 8 of 10 runs of `FuzzMerge`, at 1 to 29 seconds. Five of the 27 finds came after 25 seconds [measured by the integration of that round on 2026-12-12, Apple M4 Max, Go 1.26.0, under a load average of 4.5 to 11]. `FuzzCacheDecode` now also checks, right after `Decode`, that the snapshot holds the placement the full placement gives over its rows (`wantPlacedAsFull`, as `FuzzMergeAfterDecode` does), as the main Claude session decided, so that a folder entry whose hash is not its node's name's fails the target again: no query panics on such an entry, and the round trip's `Decode`, planted too, accepts it again [judgement, from the code; the target without the check passed three caches one bit from its seeds, each with such an entry, in the planted build]. At commit `9432677`, ten runs with that check and ten without it, made as above and interleaved, found the plant in 10 of 10, at 1 to 16 seconds, 9 of them within 8 seconds, each through a folder entry that the full placement does not give (4 with another hash, 5 in another folder, 1 naming another node), and in 8 of 10, at 1 to 28 seconds, each time `List` panicking as before; the two runs that found nothing ran 23,669 and 29,969 inputs. One 60-second run of the target without the plant, with 4 workers and an empty fuzz cache, ran 105,457 inputs with the check and 103,920 without it [measured by this agent on 2026-12-12, same Mac and Go, under a load average of 3 to 9.3]. `FuzzMergeAfterDecode` and `FuzzMerge` were not measured again at `9432677`. For the owner: the signal this section asks for is a find "within one 30-second smoke run", and CI's smoke runs on hosted runners, whose cores are slower than this Mac's, so a target whose finds here came as late as 25 to 29 seconds may miss "within one 30-second run" there more often [judgement]. No limit or time is changed here.)*
- `./internal/state FuzzDecode`: arbitrary state-file bytes for every file kind, as above.

Each new target also gets the signal design 11.2 asks for beside its run count (Condition 14): a planted bug, behind a test-only switch, that the fuzzer must find within one 30-second smoke run, tried once when the target is added, with the result in that pull request [judgement].

`internal/tree`, `internal/state` and `internal/sim` join `ci/must-run.txt` in the change that gives each its first test.

### 11.6 Other tests

Every test in `internal/engine` cites at least one rule (`TestRuleCoverage`); the rule each one cites is named where it is not obvious.

- **Tree:** opposite discards leave both heads kept and the node void, a third discard leaves it void, and a `put` naming every live head leaves one head (`TestMergeOppositeDiscardsResolvable`, proposed F-203); a parent that is a deleted file sends the child to `Recovered` at once, a parent of unknown kind makes it an orphan until the kind arrives, and a deleted folder that is an ancestor of a live node is kept, also through a chain of deleted folders (`TestMergeParentCases`, proposed F-206 and F-207).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-2. `TestMergeParentCases` adds the case where a winning move leaves a deleted folder that holds a conflict head.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. `TestMergeOppositeDiscardsResolvable` adds: a delete naming every head ends a void node as Deleted.)*
- **Create:** `Create` writes nothing until two different groups of the recovery key were confirmed, and a wrong group confirms nothing (`TestCreateNeedsReadBack`, F-142 and F-143, the groups and typing rules the read-back uses).
- **Commit:** stale views (`TestCommitStale`); group bases (`TestCommitNamesWholeGroup`); the floor with a fake clock (`TestCommitFloor`, proposed F-231: a commit asked for 2 seconds after the last segment waits 3 seconds on the clock's timer, so no two segments are sealed less than 5 seconds apart, and a cancelled context ends the wait with nothing written); write order with a recording store (`TestCommitWriteOrder`: packs, a listing that finds each pack at its size, then the segment); every line of the crash table, with a store that fails after each `PutNew` (`TestCommitCrashTable`); each write stop (`TestCommitRefusesWhenStopped`, a table); "provider full" refuses commits, lets one try every 10 minutes, and ends with the first write that succeeds (`TestProviderFullClears`); `ErrNameTaken` seals again; `ErrCreateOnlyUnsupported` stops writes and keeps reads; two runs with `TestOnlySource` and a fake clock give identical bytes (F-179); concurrent commits under the race detector keep one unbroken chain.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-3. `TestCommitNamesWholeGroup` adds two cases: after two devices renamed a file alike, a move of the collapsed file leaves one kept head and no conflict copy; deleting a conflict copy whose group has two members removes both.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. Add `TestCommitDiscardsAllIsDelete`: discarding the plain file and its conflict copy in one batch writes one delete naming both, and the node is Deleted.)*
- **Batches and files** (proposed F-232 unless named): `SplitBatch` never splits a unit and every part fits (`TestSplitBatchKeepsUnits`); a batch over the estimate gives `ErrBatchTooLarge` with no `PutNew` (`TestBatchTooLargeWritesNothing`); a file too large is refused before any read, or after the counting pass, with no pack written (`TestFileTooLargeStopsEarly`); a size that differs from `Op.Size`, or a `Stable` check that fails, gives `ErrContentChanged` (`TestContentChangedFailsBatch`); a label of more than 64 bytes is cut at a UTF-8 boundary (`TestLabelCutAtUTF8Boundary`, F-107); a reused pack is read again once its size or time changes or 10 minutes pass (`TestDedupRechecksPack`, F-096).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. `TestDedupRechecksPack` becomes: a pack replaced by other bytes of the same size and time between two commits is not reused by the second, and the chunk is stored again.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. `TestContentChangedFailsBatch` adds: a retry after a failed 1 GiB commit writes only the changed chunks; a change early in a large read stops before the next pack.)*
- **Read:** one header read and one frame read for a read inside the third chunk; a changed frame byte gives "not delivered" for an unchecked pack and a refused chunk for a checked one; 0x03 into a held, a missing and a filter-refused segment; a moved file whose `put` is no longer a head reads through that `put`'s record (`TestReadMovedFileWhosePutIsNotAHead`); a refused version reads under its retired key (`TestReadRefusedVersion`, proposed F-218); a dropped pack and a truncated pack that no device reads are reported after 24 hours (`TestMissingPackReportedAfter24h`, F-023 and F-188).
- **Open:** `ErrLayout` for `KEYS/` and for a link in place of `packs/` (`TestOpenRefusesLayout`, proposed F-198); a keychain key or an old password that opens only a superseded key's files gives `ErrStaleKey` (`TestOpenRefusesOlderKey`, proposed F-213); a keychain key whose key file left the folder opens read-only as an older vault (`TestOpenCurrentKeyFileGone`, proposed F-223).
- **Key files and acceptance:** keys before segments with a recording store (`TestRefreshKeysFirst`); a current key is never retired, against a planted history entry (`TestRetirementSparesCurrentKey`); the cases of 7.3 as one table (`TestAcceptanceFilterCases`); a block recorded from a file that becomes superseded stops counting unless the newest key's file carries it, and a block from a current key's file that left the folder keeps counting (`TestCountingBlocksFollowNewestKeyFiles`, proposed F-215); a gap reported at 24 hours; R7-18's waiting; refused facts survive the segment's removal (`TestRefusedFactsSurviveRemoval`); reversal after unlock (`TestReversalAfterUnlock`), also when the segment had already left the folder (`TestReversalAfterSegmentLeft`, proposed F-219); the hold ends at unlock and at set-aside, also when its trigger left the folder, and survives a restart, and Commit is Locked throughout (`TestHoldEnds`); a newer key file still arriving holds merging (`TestHoldWhileKeyFileArrives`, proposed F-220); a key file not delivered for 24 hours counts as missing (`TestOlderVaultUndeliveredKeyFile`, proposed F-223); withholding is warn-only (`TestWithholdingWarnOnly`, proposed F-233).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. `TestHoldEnds` adds: a trigger set aside while still arriving Locks again once it arrives whole, and a new password then ends the hold.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-8. `TestAcceptanceFilterCases` adds: a merged segment in the middle of a run leaves the folder; the run's earlier segments stay accepted, also after accepting the folder.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-13. `TestAcceptanceFilterCases` adds: a thief's merged old-key segment stays out of the view while an unreadable current-generation key file is present.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-14. `TestAcceptanceFilterCases` adds: during a hold, a current-key file with a new block that accepts old-key segments does not merge them; after unlock of the newer key they are refused.)*
- **Accepting the folder** (proposed F-226): after keys/ is rolled back past a key replacement, accepting writes the current key's file back and nothing is ever sealed under a key that no key file in the folder holds (`TestAcceptWritesBackCurrentKeyFile`); after a commit, a crash before the cache write and a dropped segment, `AcceptResult` names the committed version (`TestAcceptResultNamesOwnVersions`); each damaged durable file, as the table of 7.7 says (`TestAcceptWithDamagedState`).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. `TestAcceptWithDamagedState` adds: `anchors` damaged, `keyfiles` intact, old password: `ErrStaleKey`, nothing written.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-6. Add `TestAcceptWritesBackBesideJunk`: junk at the newest key file's name for over 24 hours; accepting ends the older-vault state on this device and on another.)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. `TestAcceptResultNamesOwnVersions` adds: another device's version whose segment vanished before a tree rebuild (forced by a changed Unicode-tables key) is listed; and a crash after the seen reset still returns the list after a restart.)*
- **State:** newer, older and damaged files of each kind, one copy and both copies; a crash between the temporary file and the rename leaves the old file; no secret in any state file after a scenario (6.4).
- **Store:** decision 26's two cases (10.1); `ModTime` in listings; `ShardTimes`.

## 12. Work breakdown

Each slice is one pull request, reviewed on its own, with its own red and green.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-16. Slices that wait for an owner answer (13.2): question 1, SC-24's test (slice 7); question 2, step 7 of the merge (slice 2); question 3, slice 6 and the rule text of F-213 to F-220 and F-224; question 4, F-236; question 5, the sentinel's 24-hour grace (slice 4).)*

*(Note beside the original, 2026-12-09, by the main Claude session: the owner answered all six questions on 2026-12-09, "yes to all six" (13.2), so no slice waits for an owner answer.)*

1. **Groundwork.** The rules of 11.1 added to the specification with their `rules-later` lines and change-log entries; decision 26 in `store` (10.1); `Item.ModTime` and `ShardTimes`; the four `format` additions; `names.UnicodeTables`; `platform.WriteFileAtomicFunc`. Its tests show the store's exact-name and link refusals, the new format functions' refusals and fuzz-safety, and the streaming atomic write.
2. **Tree.** Steps 1 to 10, void discards and the parent cases included, the queries, `Encode` and `Decode`, the property tests, `FuzzMerge` and `FuzzCacheDecode` with their planted-bug signals, the golden trees and the independent decoder's tree. Its tests prove order independence, removal, the rules F-199 to F-211, and SC-46 and SC-47. Needs slice 1.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. Slice 2's layout keeps non-head version rows in the cache file, read on demand (3.7), and its exit includes `BenchmarkMemoryAt200k` (9.5). The layout gets its own short review before slice 2's code.)*
   *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decisions L-1 and L-14. Slice 2 builds on `docs/design-m2-tree-layout.md` with its conditions LR-1 to LR-24 applied: in the M2R-11 note above, read "keeps every version's row in an append-only history file, read on demand through the tree's `Store`" for "keeps non-head version rows in the cache file, read on demand" (3.7). It adds the layout's `Store`, `Spill` and `Builder`, the tests of its 3.5, `TestArchTreePure` among them (2.1), and the changes to F-200 and F-202 with the independent decoder's tree (3.3 steps 2 and 3), and it settles the review's NOTE-level findings where it writes the text they touch (layout section 12). Its exit includes the layout's benchmarks, `BenchmarkTreeMemoryAt200k` and the history benchmarks (9.5), and waits for owner question 6 (13.2); its code does not.)*
3. **State.** The file format, every file kind with `keyfiles` and `seen/tags`, the two copies of durable files, sharding, schema versions and `FuzzDecode`. Its tests prove atomicity, repair from the second copy, version handling and bounded decoding. Needs slice 1.
4. **Engine, reading.** `NewVault` and `Create`, `Open`, `Refresh`, `Snapshot`, `Read`, `Content`, `MatchContent`, `Unlock`, `PlanAcceptFolder` and `AcceptFolder` with the write-back and the rebuild of damaged state; key-file processing with the key ring, supersession, anchors, `keyfiles`, Locked, set-aside and an older vault; the seen set, report-only and withholding; the presence check of packs; timers and status. Segments under retired keys simply wait until slice 6. Its tests prove F-081, F-082, F-084, F-162, F-164, F-165, F-171, F-187, F-188, F-189's key-file half, F-198's engine half, F-213, F-221 to F-226, F-233, and SC-35 without the hold. Needs slices 2 and 3.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-15. Slice 4 cannot show Commit's refusal, which slice 5 builds, nor the hold, which slice 6 builds, and 11.2 asks for a red from missing behaviour, not a compile error. So the Commit-refusal halves of F-082, F-165 and SC-35, and F-226's "nothing sealed under a key no key file holds", move to slice 5, and the hold halves of F-224 and F-226 (`TestHoldEnds`) to slice 6. Each rule's `rules-later` line stays until the slice that completes it. F-189's record-level maximum and `TestLostStateRejoin` (SC-16's engine half, a fresh tag) are slice 5's [judgement].)*
   *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, `docs/design-m2-tree-layout.md`. Slice 4 also takes the engine's duties that the layout and its review give: the `tree.Store` over a `state.Log`, opened and cut back at Open to the length the cache records (L-6); merging a large catch-up in published steps that end at segment boundaries, each published after the refresh's seen set, refused facts and own record are saved (L-12, LR-2); unpublishing before a rebuild during a session (LR-13); a seen segment that has left the folder recorded as not merged and merged when it returns, a rebuild after a store read error waiting while any seen segment is missing, and a rebuild or removal forcing the next cache write (LR-10); the cache written as L-11 says; a seen row of about 88 bytes, with the fields LR-16 names; the full listing done one shard at a time, or its transient counted in the peak (LR-18); and, before its code, the main session's choice of the memory limit with the inline-table cache full, 98 or 106 MiB, and of cut 2 (L-14, LR-14).)*
5. **Engine, committing.** `Commit`, `SplitBatch`, the gate and floor, chunking with the stability check and the record cap, dedup with its 10-minute rule, inline or pack, sealing, the write order with the per-record write-ahead, the fork rule and the seen list, and `AcceptResult`'s own versions. Its tests prove F-096, F-107's cut, F-109, F-114, F-197, F-227 to F-232, SC-15 and SC-45. Needs slice 4.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. Read "dedup with its check in every commit" for "dedup with its 10-minute rule".)*
6. **Acceptance.** Retirement, counting blocks and runs, the walk, waiting and refused, re-judging, reversal (after the segment left too), the refused facts, `ReadRefused`, and the merge hold with all its triggers and its endings. Its tests prove F-185, F-212, F-214 to F-220, F-234 and F-235, and SC-35 with the hold. Needs slice 5.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-15. Slice 6 also proves the hold halves of F-224 and F-226 (`TestHoldEnds`).)*
7. **Simulator.** `internal/sim` with its faults and invariants, and the simulator scenarios. Its tests prove SC-01 to SC-09, SC-17, SC-23, SC-24, SC-27 and SC-28, and the five invariants. Needs slice 5, and slice 6 for SC-17 and the refused-version cases.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-15. Read "SC-01 to SC-03 and SC-05 to SC-09" for "SC-01 to SC-09": SC-04's test is slice 4's.)*
8. **Measurements.** The benchmarks of section 9 (start-up, segment budget, small-file cost, memory) and SC-44's start-up half; the CI lines that run the start-up benchmark once per run and all of them nightly; the record in this document's section 9. Needs slice 5.

**Exit.** No line of `ci/rules-later.txt` names M2; `ruleMilestone` is 2; every row of 11.2 is marked; `internal/tree`, `internal/state` and `internal/sim` are in `ci/must-run.txt`; the measurements are recorded; the adversarial pass on data loss is filed.

## 13. Risks and open questions

### 13.1 Data-loss risks first

1. **A merge bug drops a version.** Guarded by `TestMergeNothingDropped`, the permutation and removal tests, and invariant (1) after every scenario. The void-discard rule and folders kept for their children (3.3 steps 5 and 7) exist only so that nothing is dropped. A void node is resolved again by a version naming every live head, never by a clock (3.3 step 5); if M3 kept committing discards there instead, the copy the person deleted would come back each time (flagged to M3, 1.4).
2. **A wrong retirement refuses legitimate data.** A current key is never retired (7.2), supersession needs a real key, and refusal is judged again when the inputs change (7.3). Residual: a device that loses its local state forgets retirements whose key files left the folder; two copies of each durable file and the copies in `keyfiles` make that rarer (6.1, 7.7).
3. **A thief's change reaches the mirror.** The hold (7.6), the hash-anchored walk (7.3) and the chunk-list comparison at Q's own boundaries (7.5) guard it. Residuals: as design 8.5 states, an edit the person saves on top of the thief's content is committed, and status names its path. And a holder of the current key can plant a `cutoff` block before the replacement that the replacement then copies forward, so segments it withheld are accepted after it (7.1). M2's reader cannot tell that block from a real one; closing it is M7's and the specification's.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-14. The hold now also covers `cutoff` blocks planted after the replacement (7.6).)*
4. **Own writes lost after the provider drops a segment and the person accepts the folder.** `AcceptResult` lists the versions that left the view, own ones first, taken from the record of own segments, so a version committed just before a crash is listed too (7.7). M3 must commit them again from the mirror; if it does not, those versions exist only on this device. This is flagged to M3's design.
5. **A crash between the write-ahead and the segment.** The sequence number is reused, the first hash stays own, and equal content forms one group (4.9). Residual: two own segments with one sequence number if a lost rename had been uploaded; both are kept as data.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-23. A new file committed again can show twice, once with a suffix, if the abandoned segment arrives; the check now in 4.9 step 3 removes a flush error after the rename as a cause.)*
6. **A stale or damaged cache hides records.** The cache key covers every input, its hash is checked, and it is rebuilt from the merged segments whenever in doubt (6.2).
7. **Lost or damaged local state.** With state lost, the device trusts the first key file it sees, draws a fresh tag, and starts every clock again; a rollback made meanwhile is not detected, and its own refused segments are no longer known as its own, so rows 25 and 26 move its late saves to the trash instead of committing them again (6.2). Nothing is deleted: the mirror's rule "no base means never delete" is M3's, the trash keeps the files for 30 days (design 8.6), and `doctor` can write a refused change out (7.5). Damage to one copy of a durable file is repaired from the other; damage to both stops the vault, and accepting the folder rebuilds what it can and says what is lost (7.7). If `anchors` and `keyfiles` are both lost while the newest key file has also left the folder, an older key can become current again; that needs four damaged files and a rollback at once, and is stated, not guarded.
   *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. Read "that needs both copies of `anchors` and of `keyfiles` damaged, and an old password or recovery key" for "that needs four damaged files and a rollback at once". With `keyfiles` intact, 7.7 step 1 refuses the old credential.)*
8. **Inline chunks in a refused segment.** Read anyway, by chunk id (proposed F-235), so an accepted file stays readable.
9. **Names on a disk that ignores letter case.** The tree keeps colliding names apart by collision key, but `names.CollisionKey` has a known gap (dotless i, sharp s), where a case-insensitive disk may treat two different keys as one file. That is M3's materialization to guard; the gap is unchanged by M2.
10. **Memory over budget.** Not data loss, but an agent killed for memory protects nothing; measured in 9.5.
    *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-11. The corrected estimate (3.7) passes M2's share of the budget across its range; slice 2 measures it.)*
11. **What the device whose edit lost shows.** On the device whose own edit lost the plain name (SC-01), M3's base for that path is its own edit, a losing head that the winner does not descend from. Design 7.2's table sends that cell to row 13, "no mirror write", for good, so that device would keep its own content at the plain name. M3's plan needs a row for "B is a live losing head": write the winner at the plain name and keep B at its conflict-copy path, with B as that path's base. The seam is the slot `Snapshot.Heads` gives (1.4).
12. **A pack replaced at the same size.** Listings compare names and sizes only, so a pack or seen segment replaced in place by other bytes of the same size and time is found only when it is next read (5.6, 5.7), and dedup may rely on such a pack for up to 10 minutes (4.4). The heal of M3 then rewrites the content from the mirror.
    *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. Dedup no longer relies on such a pack: every commit checks each pack it reuses (4.4). The clause "and dedup may rely on such a pack for up to 10 minutes (4.4). The heal of M3 then rewrites the content from the mirror" no longer applies.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-24. Item 13: on a device that never saw a refused version Q, an accepted edit based on Q leaves Q's accepted ancestor a head, shown as a conflict copy that other devices do not show (against R7-16's "no false conflict"); deleting that copy is safe.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-27. Item 14: until specification decision 24 is settled, a OneDrive vault on Windows can turn report-only whenever OneDrive frees space (5.6, section 10).)*

*(Note beside the original, 2026-12-09, by the main Claude session: slice 1 review, finding code/link-swap-after-layout-check. Item 15, a residual: the store checks a kind folder or a shard folder by its name and then uses it by its path, so a folder swapped for a link between the check and the use is followed once, and a write can land outside the vault folder, as `doctor`'s own residual says of its reads (specification section 12, "Residuals this draft states"). Only someone who can change the vault folder can swap it, and the bytes written are sealed. A pack written outside is not found by the listing that 4.9 step 1 makes before the segment, so no segment names it, and a segment written outside is a seen segment missing from the folder, which the sentinel reports (5.6) [judgement]. Closing it fully needs every step done relative to one open folder, which a create-only rename does not offer on every system.)*

### 13.2 Questions for the owner

1. **Decision 15 (design section 14), still open.** One device renames a file while another edits it, before they sync. In the alpha both are kept: you see the edited file under its old name and the renamed copy as a conflict copy, or the other way round. Do you accept that? **Recommended: yes.** Nothing is lost, and merging the rename with the edit can come later. SC-24 tests this behaviour.
2. **A folder deleted on one device while another device adds a file to it.** No document settles what every device then shows; design 7.2.1 says "the folder stays" only for a file the deleting device itself had not saved yet. **Recommended: the folder comes back, holding only the new file.** The alternative is that the new file appears under `Recovered`. This document builds the recommendation (3.3 step 7).
3. **The rules for a lost device's later writes, as M2 builds them.** The design's correction says you have not seen the rules that define your Ruling A choice: the cutoff stored inside the new key file, accepted runs anchored by hashes, merging paused while a newer key file is unread, refused changes kept but inert and reverted on devices that showed them. M2 builds that reader side before M7's design restates the rest (7.8). **Recommended: accept them**, as restated in section 7. They keep your choice of a cutoff and close the hole where deleting a separate cutoff record reopened the old key. One gap stays open for M7: a stolen device that still holds the current key, before you replace it, can plant an entry that later lets changes it held back through (7.1).
4. **Specification decision 27.** Should readers skip the files that systems and sync tools drop into folders (`Icon` with a carriage return on macOS; `desktop.ini` and `Thumbs.db` on Windows) inside `keys/`, `packs/` and `log/`? **Recommended: yes, skip exactly those names and list them as notes.** Today one of them in `keys/` makes `doctor` report damage.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-16. Question 3 also changes the design's notes in at least two ways you should see before you answer: a current key is never retired, even when a key file's history names it (M2-D24); and a refused change is judged again when its inputs change, so it can later become waiting or accepted, where the design treats refusal as final (M2-D28). In plain words, "accepted runs anchored by hashes" means a segment under a replaced key is let in only if the new key file lists its device and position and the chain of hashes reaches it; "inert" means a refused change stays in the folder but changes nothing. Section 12 says which slices wait for which answer.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-19. Question 5, new. A file in the vault folder that this device already merged comes back at a different size, for example cut short by the sync client. Design 6.6 and SC-17 say the device then stops changing anything (report-only) at once; this document waits 24 hours first, so that online-only files of OneDrive or iCloud do not stop a vault (5.6, M2-D18). Do you accept the 24-hour wait? Recommended: yes [judgement]. The file's changes are already merged on this device, so waiting loses nothing, and a file that stays wrong is still caught after 24 hours. If no: report-only at once, as design 6.6 says, and a vault may stop whenever a sync client is slow to put a file back.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-32. Question 3 also carries a third gap left for M7: a stolen device that still holds the current key, before you replace it, can make every device read-only for good, with a key file that demands a newer CloudCrypt or a change no build understands, and the key replacement that would cure it is itself a write these rules stop (7.1).)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-49. Question 2 has one more consequence: the folder that comes back keeps its old name, so if the person had already made a new folder of that name, the new one is shown with a suffix such as "Taxes (1a2b3c4d)", and M3 renames it in the mirror.)*

*(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-14 and condition LR-21. Question 6, new. Design 11.4 gives the agent a memory budget of 150 MiB at 200,000 files, measured after it hands back to the system the memory it no longer uses. Which memory does the budget count: only the data CloudCrypt keeps in use, or all the memory the operating system shows for CloudCrypt? The second also counts the memory Go itself needs to run the program, and memory not yet cleaned up. Recommended [judgement]: the memory the operating system shows, which is what a person sees in Activity Monitor on a Mac or Task Manager on Windows, with the data in use also reported, because that is the number a person sees, so a budget kept on the data alone could be met while CloudCrypt shows more than 150 MiB. If you choose it: at today's estimates about 12 to 15 MiB of the 150 are left for Go's own memory and memory not yet cleaned up [judgement], so the margin is thin and one of the planned memory cuts (9.6) may come sooner; the test reads Go's own count of that memory, which is close to what those tools show [judgement]. If you choose the data in use only: M2's limit stays about 98 MiB of data, and CloudCrypt can show more than 150 MiB in those tools. Slice 2's exit waits for the answer; its code does not (12).)*

*(Note beside the original, 2026-12-09, by the main Claude session: the owner's answers. Asked the six questions with their recommendations on 2026-12-09, the owner answered at about 22:00 Eastern that day, verbatim: "yes to all six". So: (1) a rename on one device and an edit on another keep both, one shown as a conflict copy (decision 15; SC-24's test, slice 7); (2) a folder deleted on one device while another adds a file to it comes back holding the new file, keeping its name, and a new folder of that name made meanwhile is shown with a suffix (3.3 step 7, M2-D8, M2R-49); (3) the reader-side rules for a lost device's later writes of section 7 are accepted as M2 builds them, with the gaps left to M7 stated (7.1, M2-D24, M2-D28, M2R-32); (4) readers skip `Icon` followed by a carriage return, and `desktop.ini` and `Thumbs.db` in any ASCII letter case, in `keys/` and the shard folders, and `doctor` lists each as a note: the specification gains F-236 and decides its decision 27 (10.2); (5) a seen segment that is present but not delivered, at another size, makes planning report-only only after 24 hours (5.6, M2-D18, M2R-19); (6) the 150 MiB budget counts the memory the operating system shows for the program, after it hands back what it no longer uses, with its live data also reported; slice 2's memory benchmark fails on that measure (LR-21, 9.5). Nothing now waits for the owner in this design.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: answer (4) in the note above says "in `keys/` and the shard folders", where question 4 asked about files "inside `keys/`, `packs/` and `log/`". F-236 now follows the question: it also names files directly inside `packs/` and `log/`, which `doctor` lists as notes (the notes beside 10.2).)*

### 13.3 Other open items, decided here

- **The owed re-check.** Design section 12's Gate 0 note says "a re-check of the 2026-12-08 correction notes runs with M1's format spec"; the specification's draft 1 log says it "has not run", and no later record says it ran. M2's delta check of section 7 covers the reader-side notes, standing in for that re-check on what M2 uses [judgement] (M2-D53). The rest stays owed.
- **Equal bytes under two keys** stay a conflict (3.3 step 6), a residual that loses nothing.
- **Same-size, same-time changes** to a seen segment or a pack are found only when it is next read (5.6, 5.7; 13.1, item 12).
- Everything else this document decides is in section 14.

## 14. Decisions for review

Each entry is a choice made where the design was silent or worded otherwise. "Note beside" means a dated note this document proposes, to be written after the delta check.

- **M2-D1** The merge, acceptance, state and commit rules become numbered rules of the specification (11.1), and the golden vaults gain a tree listing that the independent decoder also renders. Why: specification section 11 leaves "how records combine" to M2, goal G6 and claim C13 need an independent reader to get the same tree, and engine tests must cite rules. The merge rests on the specification's open decisions 8, 17, 18 and 30, which the specification change asks the main session to accept.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-47. The merge also rests on open decisions 6 (names used as stored, 3.3 step 9) and 13 (the 256 base-id cap, 3.3 step 5); the specification change lists every open decision M2's rules rest on, or says why only these four need acceptance before code.)*
- **M2-D2** A version id is the SHA-256 of the whole encoded record (F-129, M1 code, the vectors), not of "the record body" (design 6.5). Note beside 6.5.
- **M2-D3** A folder in a cycle goes under `Recovered` at once (design 6.5), not after the orphan hold (7.1's parenthesis): every record of a cycle is present, so "not here yet" has nothing to wait for. Note beside 7.1.
- **M2-D4** Order: written time as a signed integer, then version id as an unsigned number; the larger wins (J5's "the later edit"; F-085's tie-break). A conflict copy's date is its head's written time; its label is its segment's.
- **M2-D5** The group key ignores modified time and chunk locations; equal bytes under two keys stay a conflict.
- **M2-D6** Folders never show conflict heads; the winner's placement holds and the losers stay in history. Design 7.1 says "several live heads that differ: a conflict". Note beside 7.1.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-28. The losing placements also end with the folder's next version, and `Status` reports them warn-only (3.3 step 6, 5.8).)*
- **M2-D7** Discards apply only to their own node's versions, wait for an absent target, are inert otherwise, and never remove every live head: such a node's discards are void, and it shows all its heads. Design 7.1's literal rule would let two opposite resolutions hide both copies. The newest discard is not made to win instead, since the discards' written times would then decide which versions are kept, and design 7.1 lets a clock decide only a name.
- **M2-D8** A deleted folder that is an ancestor of a live node stays, at its last placement (owner question 2). "Ancestor" is found by walking up from live nodes, so the rule does not depend on what is rendered.
- **M2-D9** Collision order by placement-since, then node id; the suffix " (8 hex)" before the last extension, lengthened to 16 and 32. Design 6.5 says only "the earlier version keeps the name" and "a deterministic suffix".
- **M2-D10** `Recovered` is renamed "Recovered (CloudCrypt)" when a real root node collides with it.
- **M2-D11** A move follows its base through moves to a put; a move onto a delete or another node is no version; a refused base gives the latest accepted content (3.3 step 3).
- **M2-D12** The engine adds a base's whole group to the base, so an edit of a collapsed file creates no phantom conflict.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-3. For a move, which holds one base, the other members are ended by discards written with it; a discard of a group member is one discard per member (4.2).)*
- **M2-D13** ErrStale's head set includes applied discards; parents are not compared; the engine does not retry.
- **M2-D14** Commit waits for the floor; separate calls are not merged into one segment. By the measurement workload's own arithmetic the floor alone misses the segment budget (9.3), so the quiet window design 6.4 offers is needed, and it goes into M3's planner.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-20. Whether the window is needed is decided from 9.2's curve, and M3 owes it with SC-44's budget half (1.4, 9.3).)*
- **M2-D15** One commit is one segment: a batch too large is refused before anything is written and split by the caller at unit boundaries. Specification section 11 asked how to split "while staying all or nothing"; this answers that no multi-segment commit is needed. Note beside specification section 11.
- **M2-D16** A fresh tag on any admitted own-tag segment not in the own record, at any sequence number. Design 6.6 and F-102 say "sequence N or more", which two clones writing the same number at once never trigger. Notes beside 6.6 and F-102.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-59. F-102's own words are "with its next sequence number or more".)*
- **M2-D17** The seen set, the refused set and the set-aside list are keyed by object id and full SHA-256, not by name (design 6.6 says "segment names"). Note beside 6.6.
- **M2-D18** A missing seen segment makes planning report-only at once; one present but not delivered waits 24 hours first; report-only ends by itself when every seen segment is back (design 7.2's "While"), or by accepting the folder.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-19. The 24-hour grace for a seen segment that is present but not delivered waits for the owner (13.2, question 5).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-27. Conditional on specification decision 24 (5.6).)*
- **M2-D19** State files are durable (migrated, and one whose two copies are both damaged stops the vault) or rebuildable (discarded and rebuilt). Design 8.6 discards any older "rebuildable file (state, cache)", and 5.2 calls state "never authoritative". Since R7-5, retirements outlive the folder, so state is authoritative, but only to refuse; the one thing it keeps without the folder is the device's own current key, which nothing is sealed under until its key file is back (6.4). Notes beside 8.6 and 5.2.
- **M2-D20** State files are written by `internal/state` with the platform's atomic writer inside a folder `plainout` approved, not "only through `plainout`" (design 8.6); the cache and the refused facts join 8.6's list of name-holding files. Note beside 8.6.
- **M2-D21** The seen set is sharded into 256 files and the own record into files of 4,096 sequence numbers, so refreshes rewrite only small files.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. Corrected: each commit rewrites one own shard of at most 256 lines four times (two copies, pending and published) and writes one new facts file twice; refreshes rewrite only the seen shards they change. With the per-record facts of M2-D60 in the 4,096-sequence shard, an import of 200,000 files would have put about 10 MB into one shard, rewritten whole at every later commit.)*
- **M2-D22** Anchors are entries per authenticated key file; the marks are their maxima over entries whose key is not superseded and whose file the person has not accepted as gone, so a superseded file's numbers stop counting (F-167's "never raises the marks", applied after the fact); supersession is permanent.
- **M2-D23** Locked also when an unreadable key file's key generation is above the current key generation, the smallest among the current key's files, besides F-082's `fileGen` rule; the hold compares with the same number, not with the recorded mark, which an old key's holder can raise.
- **M2-D24** Retired keys follow the design's fail-closed rule ("every key in the `history` block ... is retired") rather than F-185's wording, with one exception: a current key is never retired. F-185 is reworded to point to proposed F-214. Note beside the correction to 8.5.
- **M2-D25** A `cutoff` block counts while an authenticated, not superseded key file of a current key carries it, present or remembered. A block recorded from a file whose key later became superseded keeps its retirements (R7-5) but its runs stop counting unless a counting file carries it too (R7-6). Draft 1 also counted every block recorded earlier, which contradicted R7-6.
- **M2-D26** A walk requires each segment's tag, a sequence number one lower each step, and a key the run's block retires; anything else stops it.
- **M2-D27** R7-18's waiting condition counts only key ids that a visible key file of the current generation names.
- **M2-D28** Classification is judged again whenever its inputs change: a refused segment can become waiting or accepted. The design treats refusal as final.
- **M2-D29** R7-22's facts are kept per version id, not per path; chunk lists are kept instead of chunk-id digests, and "M matches Q" splits M at Q's own chunk lengths (`MatchContent`). The "nearest accepted ancestor" of R7-16 and R7-22 is a set, derived through the refused-version map rather than stored. Note beside the R7-8 follow-up of 8.5.
- **M2-D30** A segment refused by the acceptance filter still supplies inline chunks to accepted 0x03 entries. F-176's first sentence admits such a segment (present, hashing to its id, authenticated and decoded fully), and the "refused" of its second sentence is F-008's refusal by a decoder. No check is loosened: the accepted record names the segment and the chunk by their ids, which bind the bytes. Note beside F-176.
- **M2-D31** The authenticated body fields of a newer-format segment are returned by `format.OpenSegmentChain` for the filter, the fork rule and the withholding check; its records are never merged. Note beside F-008 and F-036.
- **M2-D32** The hold treats "newly arrived" as "not yet in the seen set", which survives restarts with no extra record. A key file of another format minor also starts it, and so does a newer-named key file still arriving (M2-D64); this goes beyond F-165's "keeps reading" for the other-minor case, with a note beside F-165. One rule covers planted files: an unreadable key file may hold and stop writes, since it can carry a key replacement and can be set aside; an unreadable segment never does (M2-D51).
- **M2-D33** Withholding is warn-only and counts a waiting or refused segment as delivered; design 6.6 names no action.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-45. A refused segment counts as delivered only when this device merged it before it was refused, or a merged segment chains to it (5.6).)*
- **M2-D34** M2's design restates the reader side of Ruling A's mechanism, instead of M7's design restating "the whole mechanism ... before any code uses it" (correction beside 8.5); M7 restates the writer side (owner question 3).
- **M2-D35** The simulator lives in `_test.go` files of `internal/sim`; the order in design 5.2 is unchanged.
- **M2-D36** Decision 26: exact folder names, never links (10.1); the engine refuses a broken layout with `ErrLayout` at Open and `StopLayout` afterwards. `store.Item` gains `ModTime`, and `store` gains the optional `ShardTimer`.
- **M2-D37** `format` gains `OpenSegmentChain`, `ReadObjectHeader`, `OpenPackFooter` and `TestOnlyEncodeKeyFileWithMinWriter`; `names` gains `UnicodeTables` (2.1).
  *(Note beside the original, 2026-12-09, by the main Claude session: slice 1. `ReadObjectHeader` became `ReadPackHeader` and `ReadSegmentHeader`, and `format` also gains `KeyFilePath` and `ParseKeyFilePath` (M2R-51); `store` gains `LayoutChecker` (2.1).)*
- **M2-D38** The engine's creation calls (`NewVault`, then `Create`) are built in M2 and refuse a non-empty `keys/` (F-084), so F-084's line moves from M4 to M2; the offer to join stays M4's.
- **M2-D39** Invariant (4) in M2 checks that no vault file is changed, renamed or removed; invariant (2) is checked between devices with equal inputs; design 11.2's "truncations ... identical trees" is restated as in 11.4.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-42. Invariant (1)'s M2 form is decision M2-D72 (end of this section).)*
- **M2-D40** SC-12 and SC-42 stay M3's rows; M2 unit-tests the orphan, release and suffix mechanics under rules instead.
- **M2-D41** SC-01, SC-16, SC-17, SC-27 and SC-28 end M2 as partial, since their mirror halves are M3's, and SC-44 too, since its segment budget needs M3's quiet window; SC-04 ends built.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-44. SC-15 also ends M2 partial, since its base update is M3's (11.2).)*
- **M2-D42** Proven keys win over `history` keys, and conflicting `history` keys are all tried.
- **M2-D43** Accepting the folder marks the entries of vanished key files as accepted gone, so the marks become those of the files present, while the device's current key stays current and its newest key file is written back first (M2-D55); an entry accepted as gone counts again if its file returns; it never makes a retired or superseded key current (design 7.5 says "resets the anchors ... to the folder's authenticated state").
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. Accepting with a damaged `anchors` refuses an unlocker that opens only keys older than a `keyfiles` copy (7.7 step 1).)*
- **M2-D44** Not-delivered back-off: every refresh while the file changes, else 1, 2, 4 ... minutes up to the 10-minute full listing; offline `doctor` still lists such files at once (F-018), while the device reports after 24 hours (F-188). Design 6.6 says "after 24 hours `doctor` reports it".
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-59. Design 6.6 reads "after 24 hours [judgement] `doctor` reports it"; the quotation above drops its label.)*
- **M2-D45** Misnamed files are identified once per (name, size, modification time); refusals are remembered by object id only, and refused misnamed files are read again at every full listing, so a refusal is never kept by name, even when bytes change at the same size and time (F-162).
- **M2-D46** Chunking runs under the gate; a failed op fails the whole batch, which can leave unreferenced packs. Packs from a failed commit are not reused by a retry: reuse only from packs that merged records name keeps design 7.4's "any reference is a record in a visible segment" until M8 designs the fence. M2-D61 keeps the waste small for files too large to fit.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. Replaced: within one session and for at most 1 hour, a commit may reuse chunks from packs this device wrote in a failed attempt, kept in a per-session map and checked by F-096 in that commit. The reference is then a record in a visible segment, as design 7.4 (a) asks, and the 1 hour is far inside design 7.4's 14-day fence, which M8's sweeper must keep above it (a seam in 1.4).)*
- **M2-D47** Accepting the folder returns the versions that left the view, own ones first, for M3 to commit again from the mirror; own versions come from the record of own segments (M2-D60).
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-9. Other devices' dropped versions come from the facts files, not from the tree, and the list is stored durably until the caller confirms it (7.7).)*
- **M2-D48** The 100,000-segment start-up is measured with the curve to three devices; the nightly benchmarks run on hosted Linux and macOS runners (the workflow names Linux only today).
- **M2-D49** The engine takes an explicit state root; the per-system default of design 8.6 is M4's.
- **M2-D50** A snapshot keeps chunk lists for heads only, a `move` head keeping the list it inherits, and a content digest for every file version; other content is read on demand from the segment of the `put` it uses.
  *(Note beside the original, 2026-12-09, by the main Claude session: memory layout, decision L-8. Chunk lists stay in memory for heads only, but the history file keeps every put's chunk list, so other content is read from that local file, not from the segment of the put it uses (5.7). The layout keeps no content digest: no row in its 2.2 or 2.4 holds one, and step 6 can compare the heads' chunk lists, which are in memory [judgement].)*
- **M2-D51** A segment of another format minor or a newer reader is refused per file and does not stop writes, as F-028 and F-030 are written; `Status` counts such files on a warn-only line, never as the write-stopping state "This device needs a newer CloudCrypt" of design 7.5. No check is loosened, since no source stops writes for such a file, and a stop would hand anyone who can add a file to `log/` a stop with no way out. Note beside design 7.5.
- **M2-D52** Segments that fail authentication are tried again when the keys the device holds change.
- **M2-D53** M2's delta check of section 7 stands in for the owed re-check of the 2026-12-08 correction notes, for the reader side only.
- **M2-D54** A node whose discards are void is resolved again by a version whose base names every live head, not by another discard; M3's rows 19 to 21 and `conflicts --keep` commit that on such a node, and `NodeView` says when. Design 7.2 words those rows as discards only. Note beside 7.2.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-4. When every copy is gone, that version is a delete, which Commit writes from a batch of discards that names every kept head (4.2).)*
- **M2-D55** Local state keeps the exact bytes of every authenticated key file (`keyfiles`), and accepting the folder writes the newest key file of each current key back when it has left the folder, before anything else. Design 7.5's accept-folder only "resets" state; without the write-back a device would seal under a key no key file in the folder holds. Note beside 7.5.
- **M2-D56** Every durable state file is kept in two copies, so one damaged copy is repaired from the other; design 8.6 asks only for atomic writes.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-25. Adds the load rule: when both copies decode, `<name>` wins; a durable file the manifest names that is missing in both copies counts as damaged (6.1).)*
- **M2-D57** The merge hold's record drives the Locked state, so Commit stays refused while the hold lasts even if its trigger left the folder; accepting the folder sets aside a trigger that left or never arrived, by what the record names. Design 8.5's correction ends the hold when "that file is unlocked ... or set aside", and says nothing of a file that leaves the folder first.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-7. A trigger set aside while absent stays set aside only until a file with its object id is delivered whole (7.6).)*
- **M2-D58** Each full listing, and each change of a `packs/` shard's time, checks that every pack and segment a kept head names is present at a size that covers its entries; missing data is reported after 24 hours and fed to M3's heal. Design 6.6 gives the heal (Condition 15(f)) but not how a missing pack nobody reads is found.
- **M2-D59** Creating a vault takes two calls, `NewVault` and `Create`, and `Create` refuses until two groups of the recovery key were read back, as design 8.1 asks.
- **M2-D60** The record of own segments keeps, per record, the version id, node id and kind, and the exact bytes of own `delete`, `discard` and `raise-min-writer` records, written before the segment. Design 8.5's correction asks only for each own segment's SHA-256.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-12. The per-record facts are kept in a write-once facts file per own segment (6.2), not in the shard.)*
- **M2-D61** A file whose chunk list cannot fit one record is refused before reading when its size alone proves it, and otherwise after a counting pass that writes nothing, for files whose worst case passes the cap; every pass stops at the first chunk past the cap.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-41. A file that fits after the counting pass is read twice (4.4).)*
- **M2-D62** `Op.Stable` lets M3 confirm that a file's size and time held across the engine's read, as design 5.6 asks; a failure gives `ErrContentChanged`.
- **M2-D63** A pack or segment verified for dedup is trusted for at most 10 minutes while listings show it unchanged, then checked again. F-096 and F-114 ask for the check at each reuse; reading every reused pack whole at every commit would cost up to 32 MiB a pack. Notes beside F-096 and F-114.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-1. Withdrawn. Dedup checks F-096 and F-114 in every commit that reuses a pack or segment, and 9.4 measures the cost; no notes beside F-096 and F-114 are proposed.)*
- **M2-D64** A newer-named key file still arriving starts the hold, and a key file not delivered counts as present for 24 hours only. Design 8.5's R7-4 note holds a segment "first listed in the same refresh as the newer key file" and does not say what happens while that file is still arriving; draft 1 counted an undelivered key file as present for ever.
- **M2-D65** The measurements are benchmarks (`BenchmarkStartupWithCache`, `BenchmarkSegmentBudgetMonth`, `BenchmarkSmallFileCommit`, `BenchmarkMemoryAt200k`), not tests, since a test in `internal/engine` must cite a rule and none covers time or memory; CI runs the start-up one once per run.
- **M2-D66** F-164 moves from M4 to M2: `Open` returns `ErrOtherBuild` when the device has authenticated no key file of the vault and every key file it considers is of another format minor.
- **M2-D67** "Provider full" starts when a write fails for lack of space and stops writes, as design 7.5 says, but one Commit every 10 minutes tries again, and the first write that succeeds ends it; design 7.5 gives the state no way out.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-10. A retry reuses what the failed attempt wrote, so it cannot loop on the space just freed (4.2, 4.4).)*
- **M2-D68** `Open` refuses with `ErrStaleKey` an unlocker that opens only key files of a key that state records as superseded, a keychain key or an old password alike; a keychain key whose key file left the folder opens read-only as an older vault, through `keyfiles`. Design 5.6 step 3 speaks only of a stale keychain item.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-5. The same refusal applies in accepting the folder when `anchors` must be rebuilt (7.7 step 1).)*
- **M2-D69** A parent that is a file node, live or deleted, sends the child to `Recovered` at once; a parent whose kind is not known yet makes the child an orphan root until it is. Design 6.5 speaks only of a missing parent and of cycles.
- **M2-D70** `ReadRefused` reads a refused version's content for M4's `doctor`, which writes it out through `plainout` (design 8.5 correction, R7-14, R7-17); only the engine holds retired keys.

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-6. New decision M2-D71: a key file written back from `keyfiles` keeps its exact bytes and is never sealed again; if its correct name is taken, it is written under a misnamed name (`-restored-<k>`) that readers take by content (F-019; 7.7 step 2). Proposed notes beside F-015 and F-156.)*

*(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-42. Two departures were missing from this section. New decision M2-D72: invariant (1) in M2 exempts versions lost to a permanent drop or to an accepted folder, and checks a legitimate device's own refused versions only as recorded as own and refused (8.4), where design 11.4 with R7-34 says they must come back; M3's simulator restores that check (1.4). Proposed note beside design 11.4. New decision M2-D73: the refused-changes line persists on each device until acknowledged or until a merged segment of the same tag chains to it (7.5, as corrected by M2R-18), where design 8.5's note says a legitimate device appears there only until it unlocks the new key and saves again. Proposed note beside the correction to 8.5.)*

## 15. Sources and limits

- **Read in full or in the parts named:** `CONTRIBUTING.md` and `CLAUDE.md`; the design's top notes and sections 0, 2 (J5, J7, the friction rules), 3, 4, 5.1 to 5.6, 6.1 to 6.9, 7.1 to 7.6, 8.1 to 8.6 with every note beside 8.5, 9 (in part), 10, 11.1 to 11.5, 12 (Gate 0, the milestone table, M1 in detail), 13, 14 and 15 (in part); the specification's preamble and sections 1 to 7, 9 to 12, the change log's draft entries and "Sources and limits"; `docs/scenarios.md` in full; the pre-code review's verdict, conditions 1 to 15, owner rulings, addendum 2 and addendum 4 part B; the M1 adversarial record's open items and "What was not checked" in both parts; `ci/rules-later.txt`, `ci/must-run.txt`, `ci/fuzz-targets.txt`, `internal/archtest/edges.txt`, the order, edge and sim tests in `internal/archtest/archtest_test.go`, `ruleMilestone` and `ruleSpecPackages` in `rules_test.go`, the `Makefile`, and the nightly and race steps of `.github/workflows/ci.yml`.
- **M1 code:** `go doc -all` of `internal/store`, `internal/format`, `internal/engine`, `internal/tree`, `internal/state`, `internal/sim`, `internal/platform`, `internal/wire`, `internal/seal` and `internal/names`; source read of `internal/format/segment.go` (decoding and the must-understand hold), `internal/format/objhead.go`, `internal/format/record.go` (field checks), `internal/format/vectors_vault_test.go` (the three golden vaults) and `internal/store/folder.go`; the records and written times of `testdata/vectors/vault-conflict/expected.txt`.
- **Digests:** three readers digested the sources for this drafting; their claims used here were checked against the sources above, and their measurements are labelled as theirs (9.1).
- **Measured while drafting** (9.1): a listing and a reading of 100,096 small files, and `OpenSegment` timings in a scratch copy of the repository, on one Apple M4 Max with macOS 26.7.3 and Go 1.26.0, warm caches. No repository file other than this one was changed.
- **Draft 2.** A completeness check of draft 1 found 32 gaps. Each was checked against the sources before the text changed; the main changes are these. Opposite discards no longer leave a node that no resolution can settle (3.3 step 5). Accepting the folder writes a lost key file of the current key back, keeps the hold from outliving a vanished trigger, and says what it rebuilds from damaged state (7.6, 7.7), helped by a copy of every key file and two copies of every durable state file (6.1, 6.2). The record of own segments names their versions, so own writes that leave the folder are always listed (4.9, 7.7). Counting blocks follow the newest key's files only (7.2), and the planted-block gap is handed to M7 (7.1). Missing packs are found by listing (5.7). Creation reads the recovery key back before writing (5.1). Large files and files changing during a read fail early (4.4). Several API gaps are filled (2.1, 5.1, 6.1), several tests made able to fail (11.2, 11.6), and the measurements became benchmarks (9). The reviser for draft 2 also read the design's sections 5.2, 5.3, 6.6, 7.2 to 7.5 and 8.5 again, the specification's rules F-007 to F-037, F-054, F-061, F-066 to F-086, F-094 to F-197 that this document cites (F-140 to F-147 of its section 8 among them), and `go doc` of `format`, `store`, `seal`, `names` and `platform`, plus `internal/archtest/rules_test.go` and `scenarios_test.go`, which accept benchmarks in the catalogue and ask rules only of Test and Fuzz functions.
- **Not reached:** design section 1, the "In pictures" section, and the private documents the design cites (the project review with its P0 list, the predecessor's files); specification section 8 beyond F-140 to F-147; `docs/dependencies.md`, `docs/provenance.md` and `docs/sync-root-markers.md`; the store's `Inspect` code.
- **Not checked:** every [recall] fact, in particular whether folder modification times change on network and FUSE file systems, how OneDrive and iCloud placeholders look to Go on each system, and whether any sync client changes a folder's letter case; anything under Go 1.27's Unicode 17 tables; cold caches, Windows and Linux timings; every estimate marked [judgement], above all the memory figures of 3.7, which M2's measurement settles. Draft 2's attack and crash sequences (the planted block, the rollback of `keys/`, the vanished trigger) were reasoned from the texts, not run.
  *(Note beside the original, 2026-12-09, by the main Claude session: delta check condition M2R-38. M2's measurement settles M2's share of the memory budget, not the agent's (9.5).)*
