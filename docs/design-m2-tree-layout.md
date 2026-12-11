# Design: the memory layout of the M2 tree (condition M2R-11)

**Status:** draft 1, 2026-12-09, drafted by an agent for the main Claude session, from the M2 design (`docs/design-m2-tree-and-commit.md`) at commit `1353514` and its delta check (`docs/review-m2-design.md`). Not reviewed. It writes no note into either file; section 10 lists the notes it proposes. Labels: [judgement] is an estimate or a choice made here; [recall] is a fact from memory that nobody here checked; [measured] says who measured (section 11 says how); [checked] is a fact read in the Go 1.26.0 source or its documentation. MB is 10^6 bytes and MiB 2^20 bytes. "3.3 step 9" and the like are sections of the M2 design.

*(Note beside the original, 2026-12-09, by the main Claude session: reviewed on 2026-12-09. Section 12 is the review record. The notes marked "layout review condition LR-n" apply its conditions beside the text they correct; no original text was changed.)*

## 1. Problem and budget

**In one line.** Keep in memory only what describes the current tree; put the row of every version, heads included, in an append-only history file in the state folder, one chain of blocks per node; keep no index of every version, and let version queries name the node. By the arithmetic of section 2, M2 then holds about 81 to 86 MiB at the year scale, and its rebuild peaks at about the same, against a share of about 98 MiB.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-13. "Its rebuild peaks at about the same" holds only for the rebuild at Open. A rebuild during a session runs beside the published snapshot, about 156 to 161 MiB [judgement], unless it first unpublishes (section 5). Other moments above the steady state: a spill (LR-4), the engine's full listing (LR-18) and a snapshot held through a large arrival (LR-22).)*

**The problem.** Condition M2R-11 found that with every version row in memory the tree needs about 86 to 183 MiB at the design's year scale, while M2's share of the agent's 150 MiB is about 98 MiB: 150 less M3's state table (about 44 MiB) and the engine's inline-table cache (at most 8 MiB) [judgement; the notes beside 3.7]. Its remedy keeps non-head rows "in the cache file", read on demand "through one interface", with nodes, names, head rows, head chunk lists and the 14-byte index of every version in memory, and still estimates 98 to 137 MiB. It asks for this review before slice 2's code and moves the memory benchmark into slice 2's exit (9.5, 12).

**Why not the remedy as worded.** Built from the row forms of section 2, with a 12-byte index of every version, it needs about 98 to 107 MiB at 1.2 million versions [judgement: proposer B's measured tables, with B's 22-byte index entries corrected to 12 bytes for an index built sorted]. The difference from this layout is that index (14.4 MB at 1.2 million) and the delete heads of deleted nodes (4.6 to 11 MiB). Keeping rows in the cache file also means rewriting a file of 120 to 225 MB at each cache write, and snapshots reading a file that the next write must replace (section 4).

**Constraints kept.** `internal/tree` does no I/O and reads no clock (2.1). `Merge(prev, in)` never changes prev; a snapshot is immutable and safe for concurrent use; for any record set the result equals the fresh merge of that set, removal included (3.5, 3.6). Tables are pages of 1,024 rows, copied on write (3.6). The cache decodes within bounds, with typed errors and no panic, and is fuzzed (11.5); it is rebuildable and written rarely, at Close and at most hourly (M2R-39; section 7 sets the conditions). `internal/state` stores opaque bytes and cannot import `tree`. Only the engine writes the vault folder. Linux, macOS and Windows.

**Scale.** Every figure below uses this table.

| Symbol | What | Value | Source |
|---|---|---|---|
| F | files | 200,000 | design 11.4 |
| L | live nodes, files and folders | 220,000 | [judgement: 10% folders] |
| D | deleted nodes after a year | 50,000; high case 120,000 | [judgement] |
| V | present versions | 0.5 to 1.2 million | 3.7, as corrected by M2R-11 |
| S | merged segments | 100,000 | design 6.4 |
| H | heads of nodes that are not deleted | 222,000 | [judgement: L plus 2,000 conflict and delete heads] |
| C | entries in those heads' chunk lists | 250,000 | 3.7 |
| | packs and segments those entries name | 20,000 | [judgement] |
| | mean stored name | 20 bytes | [judgement]; each 5 bytes more adds 1.05 MiB |
| | the file autosaved every minute (9.3's workload) | about 125,000 versions | [judgement] |

**What the budget counts.** Live heap after `runtime.GC` and `debug.FreeOSMemory` (9.5), for the tree and the engine together; M3's table and the inline-table cache are outside the share. Go's own overhead and the heap's growth between collections are not live heap: with the default `GOGC=100` the heap may reach about twice the live heap before a collection [recall], so the agent must set a memory limit (`debug.SetMemoryLimit`), which M3's whole-agent measurement checks.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-21. The M2R-38 note beside design 9.5 sets M2's share as 150 MiB "less M3's estimate and a margin"; this layout fails at exactly 150 - 44 - 8 = 98 MiB, with no margin. The main design's 11.4 notes measure after `debug.FreeOSMemory` because Go returns freed memory to the system only after a delay, which matters only for memory the system sees; live heap leaves out Go's stacks and its own bookkeeping [checked: they are separate classes in `go doc runtime/metrics`, Go 1.26.0]. With M2 at 83.3 to 86.0 MiB, M3 at 44 and the inline cache at 8, live heap is 135 to 138 MiB, leaving 12 to 15 MiB under 150 for Go's own memory and for garbage; a memory limit then only makes the collector run more often, and cannot hold back a live transient. So the quantity goes to the owner as a dated note beside the main design's 11.4: live heap, or the process's memory after `FreeOSMemory`. The benchmark reports both (`/gc/heap/live:bytes`, and `/memory/classes/total:bytes` less `/memory/classes/heap/released:bytes`), sizes the margin from the memory it measures outside the heap, and fails at 98 MiB less that margin.)*

## 2. The layout

### 2.1 Words

- A **page** holds a fixed number of rows (1,024 in the row tables, 3.6) or bytes (64 KiB in the name arena and the overlay). A snapshot holds pointers to its pages; a change copies only the pages it touches, once per call, and leaves other snapshots' pages as they were (**copy on write**).
- The **history store**, or store, is the file `tree.store-<generation>` in the vault's state folder (6.1). A **generation** is one such file, named by 16 random bytes the engine draws with `Options.Source`; only a rebuild starts a new one. A **block** holds rows of one node appended at one time; a node's **chain** is its blocks, each naming the one before.
- A **row** holds what one version's or discard's record fixes, and never changes once written. What can change (heads, counted bases, placement-since, a move's content, `Home`) is derived, never stored in a row.
- The **overlay** holds the rows merged since the last spill, in memory, in the store's form. To **spill** is to append them to the store.
- A **Bloom filter** is a bit array that answers "certainly absent" or "maybe present" for an id, and never answers "absent" wrongly.
- The **fast path** of a merge works from the heads in memory; the **slow path** derives one node again from all its rows, with the same function the rebuild uses.

### 2.2 In memory

Every large table is made of pages of rows that hold no Go pointer.

**Node row, 40 bytes,** one per node that has a version or is named as a parent (270,000 to 340,000). Row 0 is the root; row 1 is `Recovered`, which has no id.

| Field | Bytes | Holds |
|---|---|---|
| id | 16 | node id |
| hist | 8 | the newest block of its chain: offset (40 bits) and length (24 bits); 0 when none |
| head | 4 | its first head row; none when the node is Deleted |
| winner | 4 | head row of the winner group's representative |
| rparent | 4 | rendered parent: root, `Recovered` or a folder's row |
| flags | 2 | state (3.3 step 7); kind (for a deleted node, its latest non-delete version's); discards void; content waiting; why under `Recovered`; orphan root; has a kept placement |
| suffix | 1 | collision suffix: 0, 8, 16 or 32 hex digits (step 9) |
| nheads | 1 | heads in memory, saturating |

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-4. `hist` moves out of the node row into a table of its own, 8 bytes per node in pages of 1,024. With `hist` in this row a spill copies nearly every node page, about 10.3 MiB (13.0 at D = 120,000); in its own table, about 2.1 MiB (2.6). The node row becomes 32 bytes. Section 5 has the correction.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 3 of section 8 (the note beside it), a deleted node that is no folder and that no row in memory names has no node row and no `hist` value: an entry of 24 bytes in a directory sorted by node id keeps its id, its newest block and its kind. `Finish` takes such nodes out before it places the folders, and `Encode` writes them to the cache's directory, so a node that a merge deletes leaves memory once its rows are spilled and the cache is read back; a merge takes none out, and brings one back to the node table before it touches it. So the node rows are those of the live nodes, of every deleted folder, of the deleted nodes that a row in memory names (as a head's parent, for example), and of the nodes with no version that a record names: 220,002 rows in each case of `BenchmarkTreeMemoryAt200k`, whose 50,000 and 120,000 deleted files are all out of memory [measured].)*

**Head row, 96 bytes,** one per head of a node that is not Deleted, delete heads and discarded heads included. A head that replaces another takes its slot, so an edit changes one head page.

| Field | Bytes | Holds |
|---|---|---|
| id | 32 | version id |
| written, psince, modified | 8 each | written time; placement-since (step 9); modified time |
| sizeFlags | 8 | size in the low 48 bits; kind, node kind, executable, discarded, content waiting, is a move |
| node, parent | 4 each | node rows |
| name | 4 | offset in the name arena |
| chunks, nchunks | 4 each | range in the chunk table |
| home | 8 | segment row and record index |
| next | 4 | next head of the same node |

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 5 of section 8 (the note beside it), a head row is 88 bytes, so a page of 1,024 rows is eleven pages of 8 KiB, with nothing rounded up. It holds no modified time, which stays in the row of the put whose content the head takes, in the history. Every head with content, a put or a move whose content is known, names the block that holds that row in the table of content blocks of cut 1 (the note beside the chunk row below), and `Heads` reads the modified time from there.)*

**Chunk row, 48 bytes,** one per entry of a head's chunk list: chunk id 32; object row 4 (the pack, or the segment of a location-0x03 entry); pack offset 4 (at most 33,554,336, F-127); plain length 4; location 1; padding 3. The sealed length is the plain length plus 40, which the record decoder enforces, so it is not stored. A move head shares its put's rows. Freed ranges are reused.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-5. These two sentences name no owner and no count, so a range can be freed while a head still uses it. Example: two devices rename one file (moves m1 and m2 of put p, both heads sharing p's range), then m1 is edited; if that frees the range, the next head allocated there replaces m2's chunk list, and `Read` serves another file's bytes as m2's content with no error, since each chunk still authenticates under its own id. Each range gets a reference count over every head and move-content source that uses it, and is freed at zero; or each head owns a copy of its entries. A test compares every head's `Entry` with the `Builder`'s after: put, move, a second move, an edit of the first move, and a new put.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 1 of section 8 (the note beside it), a chunk row in memory is 24 bytes: the chunk id's first 8 bytes; object row 4; pack offset 4; plain length and location 4; and the head row whose list holds it 4. The content home is the head's, not the row's. The whole list is in the history, in the row of the put whose content the head takes, and each head keeps that row's block in a table of its own, 8 bytes a head. The chunk-id index hashes the 8-byte prefix.)*

**Object row, 16 bytes:** a pack or segment id. **Segment row, 32 bytes,** one per merged segment: object id 16; time 8; tag 2, label 2 and key id 1, each a number in a small table that stores every distinct value once; flags 1 (removed); highest raise-min-writer level 2.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-12. These numbers have no rule for a full table. F-107 allows any label of up to 64 bytes, so a writer with the current key can give every segment a new label: 65,536 segments take under 4 days at the 5-second floor, and less for a writer that ignores the floor [judgement]. Failing the merge then would stop every device, and wrapping would show another segment's label in conflict-copy names (M2-D4); neither fits a merge that must give a result for any record set (3.5). Each table gets a fallback that never fails the merge (wider numbers, or the value kept beside the row once the table is full), and a test goes past the cap.)*

**Folder index entry, 16 bytes:** folder row 4; node row 4; the first 8 bytes of the SHA-256 of `names.CollisionKey` of the stored name. Sorted by (folder, hash, node id), in pages that split in two when full; equal hashes are confirmed by comparing the keys. There is no index by rendered name: `Stat` looks each path element up by its collision key and, if that finds nothing, again with a " (hex)" suffix removed (step 9).

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: as built (commit `4abbda6`, `internal/tree/folder.go`), the pages hold 255 entries each, which with their count make 4,088 bytes in a 4 KiB allocation, and `Decode` and the `Builder` fill every page. A merge changes the index in one batch: a page that overflows on insert is split evenly into pages of at most 255 entries, a page that empties is dropped, and pages are never merged. Measured with `BenchmarkTreeMemoryAt200k` at 0.5 million versions: 3.36 MiB after Open, in full pages, and 4.04 MiB after Open's catch-up and 1,190 merges, against 2.3's estimate of 5.61 MiB for pages 60% full (its row 5). That is the run of commit `4abbda6`; at commit `05970f0`, whose workload differs, the index went from 3.36 to 4.02 MiB over the catch-up and 6,465 merges at 0.5 million versions, and over 1,271 merges at 1.2 million [measured by this agent on 2026-12-10, one run each, Apple M4 Max, Go 1.26.0]. How full the pages settle over a longer session was not measured.)*

**Name arena:** 64 KiB pages; each name is a uvarint length and its stored bytes. It holds only the names head rows and kept placements use; a head whose name equals its base's reuses its offset. `Encode` drops names nothing uses.

**Hash indexes** by node id, head version id, chunk id, segment id, object id and the overlay's version id. Each is 256 pages of `uint32` slots (row number plus one) with open addressing (an id whose slot is taken tries the next one), at most three quarters full; each page grows and is copied on its own, and the id is compared in its row. They are not in the cache: `Decode` rebuilds them with a per-process `hash/maphash` seed, so nobody can aim ids at one page.

**Bloom filter** over the version ids in the store: 512-bit blocks, 7 probes, built for twice the stored count, so 1.75 to 3.5 bytes per id; 256 pages, copied on write. When the stored count passes its capacity, `Spill` builds one for twice the count, reading the store once with `Scan`. The overlay and the heads have exact indexes, so the three together cover every present version.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-8. The probe function is not stated, and the hash indexes above use a per-process `hash/maphash` seed. The filter is saved in the cache, so a filter probed with such a seed would, after a restart, answer "absent" for stored ids: a stored base would become a pending name, a discard of a stored version would wait, and `Present` and `Version` would answer false. Every round trip in 3.5 runs in one process with one seed, so no listed test would see it [judgement]. The probes come from the version id's own bytes, or from a seed saved in the cache with the filter, and a round-trip test decodes with another `maphash` seed than the one that encoded, for example through a test-only seed switch.)*

**Overlay:** rows in the store's form in append-only 64 KiB pages, with its version-id index and each node's newest overlay row; at most 4 MiB [judgement], above which the engine spills.

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: as built in slice 2 (commit `9e1bb73`, `internal/tree/overlay.go` and `merger.finish` in `merge.go`), the overlay has no version-id index, and the Bloom filter is not only "over the version ids in the store": a merge adds the id of every record it merges to the filter at once, so the filter holds the overlay's ids too. The hash indexes are therefore those of nodes, heads, chunks, segments and objects, and "the overlay and the heads have exact indexes" no longer holds for the overlay. "Certainly absent" stays certain for every merged id, wherever its row is, which is all the fast path and the version queries ask of the index (3.1, 3.2); a "maybe" for an id in the overlay reads that node's chain, through its overlay blocks and on into the store, as a "maybe" for a stored id does. No table of each node's newest overlay row is kept either: the node's own `hist` value names its newest overlay block as an overlay tag (the block's number plus one in the offset field and 0 in the length field, which no store reference packs to, since a block is never empty), and each overlay block names the block before it. Why [judgement]: an exact index of the overlay's ids would be one more hash index that each merge copies on write and each spill empties, for answers the filter already gives, and the filter must take every id at the spill anyway. Cost: the overlay's ids count toward the filter's fill between spills (about 30,000 ids at the 4 MiB cap, LR-4's figure), and `Spill` builds the filter again once the count passes its capacity, as the Bloom filter paragraph above says. Condition LR-11 holds without the index: an overlay row is found only through its own node's chain, so it never matches another node's id.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 4 of section 8 (the note beside it), the cap is 1 MiB, not 4 MiB: the tree's exported constant `OverlayCap`, which the engine spills at once a merge brings `OverlayBytes` to it. The tree enforces nothing; the engine spills. The overlay's ids between spills, and so the filter's fill they take, fall by the same factor of four.)*

**Small tables,** Go maps or short slices copied whole when a merge changes them, about 2 MiB in all at most [judgement]: pending names (an id some base names that no present version has, with its node and the ids of the versions that name it); waiting discards; the extra holders of versions held by two or more segments, with the `Home` they give; tombstones (removed versions whose rows are in the store); the kept placement of each deleted folder (step 7), recorded when the folder becomes deleted, from the heads it had then; content sources of move heads; the last refused-version map and release set; orphan roots; conflict nodes; the tables of tags, labels and key ids.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-1. The extra holders, the tombstones and the duplicate check cover discards as well as versions, each keyed by its own record id (every record has one, F-129), and a removed segment's waiting discards leave the waiting table. Section 6 has the correction.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-3. A deleted folder's kept placement is not taken "from the heads it had then", which depends on which delete arrived last. The slow path derives it from the chain when the node becomes Deleted, with that version's written time, id and placement-since for steps 8 and 9; the kind flag of a deleted node's row is derived the same way. Section 3.1 has the correction.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-11. Pending names and waiting discards are keyed by (node, id), so two nodes that name one absent id keep separate entries. Section 3.1 has the correction.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-19. Tombstones are not small. Removal stays incremental up to a quarter of the records (section 6), and every removed version whose row is in the store needs one, heads included: up to about 300,000 at 1.2 million versions. A Go map of 32-byte ids held 20.0 MiB at 300,000 entries [measured by the review's cost lens and its skeptic], and copying it whole while prev keeps the old copy doubles that during the merge. Either tombstones leave memory (a "removed" block appended to each affected node's chain, which the slow path reads anyway, with only a count in memory), or the rebuild threshold is set by memory, for example above about 16,000 tombstones (about 1 MiB), together with LR-13's rule for rebuilds in a session.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: as built in slice 2 (commit `9e1bb73`), removal keeps no tombstone, in memory or in the store, and takes neither option of the note above. Every row, in the store and in the overlay, records the segment that holds it, one row per holding segment, so marking a removed segment's row removed makes every row it held dead, discards included: a chain read leaves those rows out (`readChain` in `internal/tree/builder.go`) and `Spill` does not append them. The segment row keeps its number, which stored rows name, and leaves the segment index, so a removed segment merged again takes a new row and holds only the records merged again (section 6). The small tables hold no tombstones (`smallTables` in `internal/tree/snapshot.go`). So condition LR-19 holds, more strictly than either option asks: removal adds no memory per removed record, only the flag on a row the segment already had. `TestMergeRemovalKeepsNoTombstones` removes a spilled segment of 2,000 records and requires the row tables and the small tables to keep their sizes. The cost moves to time and to the segment table [judgement]: until a rebuild compacts the store, each later chain read of a node that held a removed record decodes and skips its dead rows; each removed segment's row, 40 bytes as built, stays for the life of the generation; and the Bloom filter keeps the removed ids, so a stale "maybe" costs a read, as section 6 says. With no tombstones, LR-19's reason to set the rebuild threshold by memory is gone; decision L-10's quarter of the records stays the engine's choice, counted from its own records of each segment, since the tree does not report how many records a removal drops.)*

**Not in memory:** rows of non-heads; the heads of Deleted nodes; counted bases; an index of every version; the canonical listing, which `Canonical()` builds on demand (the note beside 3.4).

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 3 of section 8, also the node rows of the deleted nodes that are no folder and that no row in memory names, of which a directory keeps 24 bytes each (the note beside the node row).)*

### 2.3 Bytes at the year scale

V = 1.2 million, D = 50,000. "Measured" is live heap from proposer B's prototype of these tables, indexes included (section 11). This draft measured the row pages alone again: each cost its arithmetic to within 0.01 MiB.

| # | Item | Count | Bytes each | Arithmetic | MiB, measured |
|---|---|---|---|---|---|
| 1 | Node rows and node-id index | 270,000 | 40 + about 8 | 12.96 MB | 12.32 |
| 2 | Name arena | 220,000 | 20 + 1 | 4.62 MB | 4.44 |
| 3 | Head rows and head-id index | 222,000 | 96 + about 8 | 23.09 MB | 22.35 |
| 4 | Chunk rows and chunk-id index; object rows and index | 250,000; 20,000 | 48 + 8; 16 + 8 | 14.48 MB | 13.95 |
| 5 | Folder index, pages 60% full after random inserts | 220,000 | 16 | 5.87 MB | 5.61 |
| 6 | Segment rows and index | 100,000 | 32 + 8 | 4.00 MB | 3.90 |
| 7 | Bloom filter | 1,200,000 | 1.75 to 3.5 | 2.10 to 4.20 MB | 2.01 at 1.75 bytes; counted at 4.01 |
| 8 | Overlay | | | 4 MiB cap | 4.00 |
| 9 | Small tables | | | at most 2 MiB [judgement] | not built |
| | **Tree** | | | | **72.6** |
| 10 | Engine: seen set and its index (slice 4's layout) | 100,000 | 88 + 8 | 9.60 MB | 9.24 |
| 11 | Engine: refused facts, anchors, key files, timers, own segment ids | | | about 1.5 MiB [judgement] | not built |
| | **M2** | | | | **83.3** |

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-16. Not every figure in the column "MiB, measured" was measured: items 9 and 11 were not built, the overlay is its cap, the Bloom filter is counted at 3.5 bytes per id where 1.75 was measured, and item 10's 88-byte seen row is a choice for slice 4 that allocating such rows can only confirm. Read "MiB, allocated (proposer B's prototype)" for the column's heading, and mark items 9, 10 and 11 and the bold totals [judgement]. Design 6.2's seen row lists about 128 bytes plus the name read, and the M2R-11 note beside design 3.7 estimates the seen set at 15 to 25 MB; at that size M2 is 88.4 to 97.9 MiB at D = 50,000 and 91.1 to 100.6 MiB at D = 120,000 [judgement], a margin of about 0 to 10 MiB. Slice 4 gets the 88-byte row as a requirement with its fields and widths, for example: SHA-256 32, previous hash 32, size 4, sequence number 8, tag number 4, key number 2, flags 2 (among them "own" and "read under its correct name", other names going to a small table of exceptions), padding 4; the object id is the SHA-256's first 16 bytes (F-012), so it is not stored apart, and the own-segment ids fold into the "own" flag. Item 11's 1.5 MiB gets its arithmetic: the own-segment ids alone held 1.13 MiB as a Go map at 33,000 own segments [measured by the review's cost lens].)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: row 5, the folder index, as built and measured. Its pages of 255 entries are filled by `Decode` and the `Builder`, split on insert and never merged, so it took 3.36 to 4.04 MiB at 0.5 million versions over Open's catch-up and 1,190 merges, not the 5.61 MiB of pages 60% full that this row counts (the note beside 2.2's folder index entry).)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: rows 3 and 4 after cut 1 of section 8 (the note beside it): a head row stays 96 bytes, with 8 more a head in a table of its own for the block that holds its chunk list, and a chunk row is 24 bytes, not 48. Measured with `BenchmarkTreeMemoryAt200k` at 1.2 million versions [measured, one run]: chunk rows 11.06 to 5.53 MiB, that table 1.69 MiB, head rows 20.25 MiB as before.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: row 1, and the 48 bytes per deleted node of the bullets below, after cut 3 of section 8 (the note beside it). A deleted node out of memory frees its node row and `hist` value, 40 bytes, and takes a directory entry of 24. The node-id index frees nothing at these counts: each of its 256 pages doubles at three quarters full, so with ids spread evenly every page holds 2,048 slots, 8 KiB, from about 197,000 to 393,000 nodes [arithmetic], and the node table holds 220,002 to 340,002 rows here. Measured with `BenchmarkTreeMemoryAt200k`, before at commit `b52416d` and after, one run each [measured]: node rows 8.25 to 6.72 MiB and `hist` 2.06 to 1.68 MiB at D = 50,000, and 10.41 to 6.72 and 2.60 to 1.68 MiB at D = 120,000; the directory 1.15 and 2.75 MiB; the hash indexes 6.96 to 6.99 MiB at most. So each deleted node out of memory saves 16 bytes of the 48 counted here [arithmetic], and one that stays in memory, a deleted folder or a node a row names, still costs its 40 bytes, its share of the index and, for a folder, its kept placement and name.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: row 8 after cut 4 of section 8 (the note beside it): the cap is 1 MiB. Measured with `BenchmarkTreeMemoryAt200k` after a session that ends with the overlay at its cap, before at commit `4a7235c` and after, one run each [measured]: the overlay, its pages of 64 KiB and its table of blocks, 4.48 to 1.20 MiB at 0.5 million versions and 4.51 to 1.12 MiB at 1.2 million.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: row 3 after cut 5 of section 8 (the note beside it): a head row is 88 bytes, not 96. The table of content blocks of cut 1 (the note on rows 3 and 4 above) keeps its 8 bytes a head, now filled for every head with content, a folder's and an empty file's too. Measured with `BenchmarkTreeMemoryAt200k`, before at commit `28908a5` and after, two runs each [measured]: head rows 20.25 to 18.56 MiB in every case, 216 pages of 1,024 rows; the table of content blocks 1.69 MiB as before; no other table moved by more than 0.01 MiB.)*

- D = 120,000: item 1 becomes 15.02 MiB, so M2 is **86.0 MiB**.
- V = 0.5 million: item 7 becomes 0.83 to 1.67 MiB, so M2 is **81.0 MiB**.
- Margin under the share of about 98 MiB: 12 to 17 MiB. Only items 7 and 1 grow with history: 1.75 to 3.5 bytes per version and 48 bytes per deleted node.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-14. Items 6 and 10 grow with history too, by one row per merged segment, and nothing removes those rows before M8: a segment row stays while a stored row's `Home` names it, and a seen row stays because the sentinel checks every seen segment (design 5.6). Each merged segment adds about 138 bytes (13.14 MiB per 100,000), besides 1.75 to 3.5 bytes per version, 48 bytes per deleted node and each deleted folder's kept placement. At the design's one-year target the totals above stand, but a second year at the table's own rates adds about 17 to 22 MiB against this 12 to 17 MiB margin, so M2 passes its share during year two, at about 100 to 108 MiB by its end [judgement]. Design 9.2 also asks for the curve up to about 360,000 segments, where segment and seen rows alone take about 45 MiB [measured by the review's cost lens, for the index design stated in 2.2]. So `BenchmarkTreeMemoryAt200k` also runs at 200,000 and 360,000 segments and reports the slope; the layout states in which year M2 passes its share at the design's rates; before slice 4 the main session decides whether cut 2 of section 8 (the seen set's hashes back to disk, about 4.6 MiB per 100,000 segments) is the plan rather than a fallback; and M8's pruning is named as what bounds items 6 and 10.)*

### 2.4 On disk: the store

- **The file:** state's header (`CCST`, schema, a new file kind "log", 6.1) and the 16-byte generation, then frames. A **frame** is a u32 length, one block, and a CRC-32C of both. CRC-32C (the Castagnoli checksum) finds damage; like the cache's SHA-256 it is not keyed (6.4). `internal/state` writes and checks frames and never looks inside a block.
- **A block** (at most 1,024 rows and 2 MiB, so the row of a 1 MiB record always fits, F-119): `CCTB`, a version byte, the node id, the node's previous block (8 bytes, as `hist`), the row count; a table of parent ids, one of names (uvarint length and bytes) and one of pack and segment ids; then the rows.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-9. The CRC-32C finds damage, not a reference that points at another valid frame. So the block decoder returns `ErrStore` for a block whose node id is not the node being walked, whose previous block does not lie strictly before it (otherwise a chain walk could loop for ever), or whose row numbers are out of range (`Home`'s segment row, the block's own table indexes); `FuzzCacheDecode`'s store image exercises each check. Section 7 has `Decode`'s part.)*
- **A row:** kind and flags (node kind, executable), 1 byte each; version id 32; written time 8. A put or move: parent and name, as numbers in the block's tables. A file put: size, modified time 8, the chunk count and each entry (location; chunk id 32; object number for locations 0x01 and 0x03; offset for 0x01; plain length). A folder put: modified time. Base count and base ids, 32 each. A discard: target 32. Home: segment row and record index. Other integers are uvarints.
- **Sizes** [judgement]. An edit with one base and one inline chunk is 129 bytes; a first put 97; a delete 79; a move 81; a discard 78; each further chunk in a pack about 40. Spills write one block per node they touch: about 0.5 to 0.75 million blocks a year, at about 85 bytes of framing and tables each. So the store is about 200 to 250 MB at 1.2 million versions and 90 to 110 MB at 0.5 million. It holds plaintext names and chunk ids, like the cache, and joins 8.6's list of name-holding files. It grows with history; only a rebuild compacts it.

### 2.5 The garbage collector

- Rows of 40, 96, 48, 32 and 16 bytes make pages of 40,960, 98,304, 49,152, 32,768 and 16,384 bytes. Each is a Go size class or a whole number of 8 KiB pages, so the allocator rounds nothing up [checked: `internal/runtime/gc/sizeclasses.go`; measured: section 2.3].
- Objects with no pointers are not scanned by the collector [recall]; it scans the slices of page pointers, a few thousand, and the small tables.
- No row carries a Go string, slice or map. A Go map keyed by 32-byte ids costs 56 to 84 bytes per entry (9.1), against about 8 bytes in these hash indexes [measured by proposer B].

## 3. What reads non-head rows, and the interface

### 3.1 One node's rows are enough

Steps 1 to 6 of 3.3 work within one node: bases count only within it (step 2), a move's chain stays in it (step 3), a discard applies only within it (step 5). Steps 7 to 10 need node rows, head rows and kept placements only. A version id belongs to one node for good, since the node id is inside the record's bytes (F-129). So every lookup by version id comes with its node, and the slow path reads one chain.

One rule changes (L-4). Step 3 makes a move whose chain reaches "a version of another node" not a version; telling that from an absent id needs an index of every version. Proposed: a move whose chain reaches an id that is not a version of its own node, absent or another node's, is a version whose content is waiting. Nothing is lost: a writer can already make such a move by naming an id that does not exist. Steps 2 and 5 need no change: an id of another node never becomes a version of this one, so keeping it as a pending name or a waiting discard gives the same tree. `doctor` (M4) finds such records with its own pass.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-6. Step 2 needs a change too, since its replacement through the refused-version map crosses nodes. If version v of node n names b, a refused and absent version of node m whose own base is n's version c, design 3.3 step 2 replaces b by c, so c stops being a head of n: n's heads then depend on a version of another node. Once b's segment is refused and removed, this layout derives again only m, which lost b, and n keeps a conflict copy that a fresh merge does not show. Only junk records with cross-node bases, written by a key holder, reach this. Decided as L-4 decides moves: a base that names a refused version of another node is ignored like any other id of another node, so only map entries whose node is n replace a base, in step 2, in step 3's refused-base case and in `Descends`. Notes are proposed beside design 3.3 step 2 and beside proposed F-200 (the note beside L-4), the independent decoder's tree follows, and `TestMergeRemovalEqualsFresh` gains the sequence.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-11. "Gives the same tree" holds only if every lookup by id also matches the node, which 2.2 does not say: its hash indexes compare only the id in their rows, and a pending name or a waiting discard holds one node. So pending names and waiting discards are keyed by (node, id); an index hit counts only when the head row's or overlay row's node is n, so a base that names another node's head never ends that head; 2.2 states that deleting from an open-addressing page keeps every probe chain whole (by moving later entries back, or by marking the slot deleted); and the merge generators add cross-node bases and discard targets.)*

**The fast path.** For each node a merge touches, its new entries are taken in base order. The node stays on the fast path when every base, after step 2's replacement through the refused-version map, is a current head, an entry earlier in the batch, or certainly absent (it then becomes a pending name); no new version is a pending name that a non-head names; the node is not Deleted; and its refused-version entries did not change. Otherwise it takes the slow path, once per `Merge` call.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-3. A node that becomes Deleted also takes the slow path. Step 7 places a folder kept for children by the latest present version, other than a delete, that any of its delete heads' counted bases name; recording that "from the heads it had then" (2.2) depends on which delete arrived last. Example: folder f is put at /A (p, written 1); one device moves it to /B (m1, base p, written 10), another to /C (m2, base p, written 20); each then deletes it (d1, base m1, written 30; d2, base m2, written 40); a third device adds file g inside it. A device that receives m1, m2, d2, g, d1 takes d1 on the fast path while the heads are {m1, d2}, and shows /B/g; one that receives m1, m2, d1, g, d2 shows /C/g, as the fresh merge does. The slow path derives the kept placement and the deleted node's kind from the chain with the `Builder`'s function, at the cost of one chain read per delete, usually one block [judgement]; the kept placement carries that version's written time, id and placement-since, which steps 8 and 9 need. The permutation tests add this sequence.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-7. The conditions miss step 3's rule that a move whose chain reaches a delete is not a version. Example: node n has one head, put p (written 1); a move m (base d, written 5) arrives before d, so m is a head whose content waits, and it wins; then d arrives, a delete with base p (written 3). Every condition above holds, but the fresh merge makes m no version and n Deleted, while the fast path has no rule that takes a head out of the versions, so n stays live and waiting here. Added condition: a new entry that a move names, directly or through other moves, sends its node to the slow path. The test that compares the fast path with the slow path names this case.)*

### 3.2 When a merge or a query reads

| Step or query | Reads the store when | How much |
|---|---|---|
| Step 1, a new entry | the Bloom filter says "maybe" for its id: a duplicate, or a false positive (0.2 to 0.3%) | the node's chain, newest block first, until found: usually one block |
| Step 2, a base | the base is not a head, not in the overlay, and the filter says "maybe": a base from a stale view (plan row 5) | the same |
| Step 3, a move | its base is a non-head in the store | the same |
| Slow path, steps 1 to 6 for one node | a late arrival that a non-head names; the node's refused entries changed; a removal (section 6); a new version of a Deleted node | the whole chain: 1 to 3 blocks for most nodes; about 125 to 160 blocks, 17 to 20 MiB, for the autosaved file |
| Steps 7 to 10 | never | |
| `Present(n, v)` | v is not a head, not in the overlay, and the filter says "maybe" | the chain until found |
| `Version(n, v)`; engine `Entry`, `Content`, `SealedByThisDevice` | v's row is in the store | the chain until found: one block for a recent v |
| `Descends(n, h, b)` | the walk from h meets a row in the store | stops at b; a false answer reads the whole chain |
| `History(n)` | the node has rows in the store | the whole chain |
| `Heads(n)`, `HeadSetDigest(n)` | n is Deleted | the whole chain |
| `Node`, `Stat`, `List`, `ListRecovered`, `Conflicts`, `Group`, `Orphans`, `Chunk`, `MaxRaiseLevel`, `Collides`, `Canonical` | never | |

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 1 of section 8 (the note beside it), `Chunk` reads the store on a hit, one block, to confirm the whole chunk id, and returns an error, so it leaves the last row of this table and the list "Unchanged, and never reading the Store" in 3.3; `Heads` of a live node reads one block for each head with a chunk list; and a merge's fast path reads a head's block only when a new head's chunk list ties with that head's on the chunk ids' first 8 bytes.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 5 of section 8 (the note beside it), `Heads` of a live node reads the block that holds the row of the put whose content each head takes for every head with content, not only for one with a chunk list, since that row holds the modified time; each block once a call. So a folder's head, an empty file's, or a move of one reads one block more, and a delete head or a move whose content waits reads none. No merge reads more than before.)*

**Cost** [measured by proposer B: `ReadAt` plus SHA-256 from the page cache, Apple M4 Max, Go 1.26.0]: 0.8 µs for 200 bytes, 2.3 µs for 4 KiB, 72 µs for 180 KiB, 0.36 ms for 1 MiB, 6.5 ms for 18 MiB. CRC-32C costs less than SHA-256 [judgement]. With a cold cache a read takes about 50 to 150 µs from a solid-state disk and milliseconds from a spinning or network disk [recall]; not measured.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-17. These are the costs of the read alone. Deriving the node costs more, and its working memory depends on a form the layout leaves open. For the autosaved file (about 125,000 rows), the review's skeptic measured 6.5 to 7.6 ms and about 10 MiB just to build a map of the rows' bases and test every id, before any decoding; its cost lens measured 16.4 ms and 20 MiB for the heads with Go maps, or 30.2 ms and 7.6 MiB with sorted slices (not reproduced). A false `Descends` keeps a visited set of up to 125,000 ids, about 6 to 8 MiB as a map. The table also disagrees with 3.1: its row "Step 2, a base" says "usually one block", but 3.1 sends a node whose base is a present non-head down the whole-chain slow path. So: the slow path's working form is fixed (sorted arrays of ids, about 64 bytes per row of the chain) and its time and size are stated from a measurement; section 5's peak table gains "the slow path on the autosaved file during a session" (about 83 + 20 + 2, some 105 MiB with maps [judgement]); 3.1 and this table are made to agree, either keeping such a base on the fast path after a one-block presence read or listing it as a slow-path trigger with its cost; and the history benchmarks report working sets.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: condition LR-17's working form is built, in the commit that adds this note (`internal/tree/workform.go`), and the slow path, `Finish` and the version queries derive a node in it, as the fast path does from its rows in full. A row of the chain is held in 56 bytes: its version id, written time, kind and flags, a number for its parent and name, and the ids its record names (its bases, or a discard's target) as references to the rows of the node that hold them, the first inline and each further one in 4 bytes; with the rows' numbers sorted by id, 4 bytes a row, steps 1 to 6 find a record by binary search and hold no map. So a row that names one id takes 60 bytes [arithmetic]. A chain read resolves the ids a row names against the rows of the block it reads, where the version a row names nearly always is, and keeps any other id until step 1 has sorted the rows; it keeps in full only the chain's newest 1,024 rows (`eagerRows`), and reads a row again from its block when the result needs it whole: the heads and the puts whose content they take, the copies of one record, and the versions that `Version` and `Heads` of a deleted node show. `History` keeps of each row, as it reads, the 24 bytes its views need (`Home`, size and modified time), and reads a block again only for a chunk list. A merge now also lets a large node's working form go once the node is stored, not when `Merge` returns. Measured on an Apple M4 Max with Go 1.26.0 [measured]: what the slow path holds grows by 58.4 to 59.0 bytes per row of the chain (`TestSlowPathWorkingForm`, three runs; 166 before). On a chain of 20,000 versions the merge allocates 235 bytes per row, block reads included, where it allocated 337, and `History` 278 where it allocated 359 (`TestSlowPathAllocation`, whose bounds go from 384 to 272 and, for `History`, from 416 to 328; 252 and 297 under the race detector). `BenchmarkTreeHistory`, once before at commit `623b186` and once after, on the autosaved file of 125,000 versions, from the page cache: the slow path takes 36.9 to 37.5 ms (78.9 to 80.5 before), `Descends` 36.7 to 38.0 ms (79.9 to 88.2), `Version` of a non-head 36.9 to 37.2 ms (78.8 to 79.6) and `History` 58.5 to 58.6 ms (110.7 to 114.1), each reading the blocks it read before, 134 to 136 of them, 15.9 to 16.1 MB; their working sets, sampled every millisecond, are at most 8.9 MiB, and 12.4 for `History` (13.4 to 21.1 MiB before). In `BenchmarkTreeMemoryAt200k`, two runs each before and after, the session's peak, which the slow path on the autosaved file of 90,000 versions sets, is 83.47 and 82.90 MiB at 0.5 million versions (94.33 and 93.94 before) and 91.95 and 91.16 MiB at 1.2 million (101.06 and 100.04) by the owner's measure, and by the live heap about 10 and 9 MiB lower than before; no table of the snapshot moved. Both checked cases are still over their limits. Not done here: 3.1 and the table above still differ on a base from a stale view; section 5's table gets its row as the note beside it.)*

### 3.3 The interface

```go
package tree

// Store holds the history of one store generation: blocks of rows, one node
// per block, that the tree appended. It is M2R-11's one interface. The
// engine implements it over a state.Log (slice 4); tests use an in-memory
// Store. A block never changes once appended, so every snapshot made over a
// Store stays valid while the Store is open.
type Store interface {
	// Read returns the block at r exactly as it was appended, or an error.
	// It may run concurrently with other calls.
	Read(r Ref) ([]byte, error)
	// Append adds blocks after everything appended before, without flushing,
	// and returns where each one is. Calls never overlap.
	Append(blocks [][]byte) ([]Ref, error)
	// Scan calls fn with every block appended so far, in file order.
	Scan(fn func(r Ref, block []byte) error) error
}

// Ref locates one block of a Store.
type Ref struct {
	Off int64  // where the block's frame starts
	Len uint32 // the block's length, at most MaxBlock
}

// MaxBlock caps one block: at most 1,024 rows and 2 MiB, so the row of the
// largest record (1 MiB, F-119) always fits.
const MaxBlock = 2 << 20

// ErrStore classes every failed read of the Store: an error it returned, or a
// block that does not decode. A *StoreError carries it.
var ErrStore = errors.New("tree: the history store cannot be read")

type StoreError struct {
	Ref Ref
	Err error
}

func (e *StoreError) Error() string
func (e *StoreError) Unwrap() []error // ErrStore and Err

// Empty returns the snapshot of no records, whose history goes to st.
func Empty(st Store) *Snapshot

// Merge returns the snapshot of prev's record set with in applied, and the
// nodes whose rendering changed. It reads prev's Store and never writes it,
// and it never changes prev. On an error it returns only the error, which
// wraps ErrStore, and prev stays valid. For any record set, the result
// equals the fresh merge of that set (3.5).
// Was: Merge(prev *Snapshot, in Input) (*Snapshot, Changes), prev may be nil.
func Merge(prev *Snapshot, in Input) (*Snapshot, Changes, error)

// OverlayBytes is the size of the rows s holds that are not in its Store yet.
func (s *Snapshot) OverlayBytes() int

// Spill returns a snapshot that answers every query as s does, with those
// rows appended to the Store. s is not changed.
func (s *Snapshot) Spill() (*Snapshot, error)

// The version queries take the node, since a version id belongs to one node
// (the node id is inside the record's bytes), and may read the Store.
// Was: Present(v), Version(v), Descends(h, b), History(id), with no error.
func (s *Snapshot) Present(n format.NodeID, v format.VersionID) (bool, error)
func (s *Snapshot) Version(n format.NodeID, v format.VersionID) (VersionView, bool, error)
func (s *Snapshot) Descends(n format.NodeID, h, b format.VersionID) (bool, error)
func (s *Snapshot) History(n format.NodeID) ([]VersionView, error)

// Heads and HeadSetDigest read the Store only for a Deleted node.
// Was: no error.
func (s *Snapshot) Heads(n format.NodeID) ([]Head, error)
func (s *Snapshot) HeadSetDigest(n format.NodeID) ([32]byte, error)

// Unchanged, and never reading the Store: Node, Stat, List, ListRecovered,
// Conflicts, Group, Orphans, Chunk, MaxRaiseLevel, Collides, Canonical.

// Builder makes the fresh merge of a record set too large for memory
// (section 5).
type Builder struct{ /* unexported */ }

func NewBuilder(st Store) *Builder

// Add appends the rows of entries to the Store, grouped by node, and derives
// nothing. Entries may come in any order, over any number of calls.
func (b *Builder) Add(entries []Entry) error

// Finish derives every node once from its rows, largest first, places the
// folders (3.3 steps 7 to 9) and returns the snapshot. b is then spent.
func (b *Builder) Finish(refused map[format.VersionID]Refused, release map[format.NodeID]bool) (*Snapshot, error)

// Encode writes the in-memory part of s, its overlay included. Decode reads
// it back over st and reads no block; it refuses with a typed error anything
// over max bytes, malformed, or naming a block past key.StoreLen, and never
// panics.
// Was: Decode(r io.Reader, max int64) (*Snapshot, CacheKey, error).
func (s *Snapshot) Encode(w io.Writer, key CacheKey) error
func Decode(r io.Reader, max int64, st Store) (*Snapshot, CacheKey, error)

// CacheKey keeps 6.2's fields and M2R-53's code version, and gains:
//	StoreGen [16]byte // the store generation the snapshot's blocks are in
//	StoreLen int64    // the store's length when the snapshot was encoded
```

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-20. `History(n)` returns every present version in one slice: for the autosaved file, 125,000 `VersionView`s, tens of MiB held by the caller even without chunk lists [judgement], and since the store keeps every put's chunk list (L-8), a view can now carry one. `History` is paged instead, for example `History(n, before format.VersionID, limit int)` with limit at most 1,024, or returns an iterator, and chunk lists stay out of `VersionView` unless the caller asks. At the year scale, `Canonical()` (about 55 to 75 MB [judgement]) stays test-only or writes to an `io.Writer`.)*

```go
package engine

// Was: Entry(v) (Entry, bool); SealedByThisDevice(v) bool; Content(ctx, ver).
func (s *Snapshot) Entry(n format.NodeID, v format.VersionID) (Entry, bool, error)
func (s *Snapshot) SealedByThisDevice(n format.NodeID, v format.VersionID) (bool, error)
func (v *Vault) Content(ctx context.Context, n format.NodeID, ver format.VersionID) (keyID [16]byte, chunks []format.ChunkRef, err error)

// Unexported: treeStore, the one tree.Store in production, over a state.Log.
```

```go
package state

// Log is an append-only file of framed blocks in the vault's state folder,
// of the rebuildable class (6.1), named <name>-<generation in hex>. It begins
// with state's header (a new kind, "log") and its generation. A frame is a
// u32 length, the block, and a CRC-32C of both. Within a session nothing in
// it is rewritten, cut, renamed or removed.
type Log struct{ /* unexported */ }

// ErrLogDamaged: a frame does not match its length or checksum.
var ErrLogDamaged = errors.New("state: a block of a log file is damaged")

func (d *Dir) CreateLog(name string, gen [16]byte) (*Log, error)

// OpenLog opens generation gen and cuts it back to n bytes, the length the
// cache names; a shorter file is an error.
func (d *Dir) OpenLog(name string, gen [16]byte, n int64) (*Log, error)

// RemoveLogs removes the other generations of name, at Open only; a file
// another process holds is left for the next Open.
func (d *Dir) RemoveLogs(name string, keep [16]byte) error

func (l *Log) Append(blocks [][]byte) (offs []int64, err error) // one write, no flush
func (l *Log) Read(off int64, n uint32) ([]byte, error)        // checked; safe for concurrent use
func (l *Log) Scan(fn func(off int64, block []byte) error) error
func (l *Log) Len() int64
func (l *Log) Sync() error
func (l *Log) Close() error
```

### 3.4 Proposed changes to the API of 3.2, 5.1 and 6.1 (for dated notes beside them)

- 3.2: `Merge` returns an error and takes a non-nil prev; `Merge(nil, …)` becomes `Merge(Empty(st), …)`, or a `Builder` at the year scale. New: `Store`, `Ref`, `MaxBlock`, `ErrStore`, `StoreError`, `Empty`, `OverlayBytes`, `Spill`, `Builder`. `Present`, `Version`, `Descends` and `History` take the node and return an error; `Heads` and `HeadSetDigest` return an error. `NodeView` of a Deleted node carries no heads; `Heads` gives them. `Decode` takes the `Store`, and `CacheKey` gains `StoreGen` and `StoreLen`.
- 5.1: `Snapshot.Entry`, `Snapshot.SealedByThisDevice` and `Vault.Content` take the node and return an error. `Entry.Chunks` is nil only while the content is waiting, since the store keeps every put's chunk list (L-8).
- 6.1: `Log` and its four `Dir` methods; `LoadCache` and `SaveCache` stay. *(Note beside the original, 2026-12-09, by the main Claude session: read "three" for "four": 3.3 lists `CreateLog`, `OpenLog` and `RemoveLogs`.)*

### 3.5 Tests

Each test in `internal/tree` cites the merge rules it checks (F-199 to F-211), as `TestRuleCoverage` requires.

- 11.4's property tests (permutations, incremental equals fresh, removal equals fresh, cache round trip) each run three ways: rows never spilled; a spill after every merge, so every slow path reads the store; random `Spill`, `Encode` and `Decode` points. Each compares every query, not only `Canonical()`, with the `Builder`'s result. Row numbers differ between the two, so no output may depend on them: every query orders by version id, node id, (written, id) or rendered name.
- `TestMergeStoreErrors`: the k-th `Read` fails; `Merge` returns `ErrStore`, prev answers as before, and a rebuild gives the fresh result.
- `TestSpillChangesNothing`, and a test-only switch that sends every node down the slow path and compares the result with the fast path's.
- `TestMergeMoveBaseOtherNode`, for F-202 as L-4 changes it.
- `FuzzMerge` gains random spill points. `FuzzCacheDecode` splits its input into cache bytes and a store image and runs every query, so the block decoder is fuzzed too; no new fuzz target (M2R-40).
- `TestArchTreePure` in `internal/archtest` (L-13).

## 4. Immutability, generations and Windows

- **Snapshots.** `Merge` and `Spill` return new snapshots and change nothing an existing snapshot holds. A page is copied the first time a call changes it and changed in place for the rest of that call. The overlay and the name arena are append-only pages; each snapshot records its own length, and a call appends in place only after claiming the space with an atomic compare-and-swap of the page's high-water mark, so a merge of an older snapshot copies the tail instead of writing where a newer one wrote.
- **Blocks never change.** `Append` writes after everything appended before, so readers and the one appender touch different bytes. The engine spills under its gate (4.2), so appends never overlap.
- **An old snapshot** stays valid while the vault is open: its pages are in memory and its blocks in the open store. After `Close`, its store-reading queries return `ErrStore`; the others still answer.
- **Generations.** Only a rebuild (section 5) writes a new generation. Snapshots of the old one keep reading it until `Close`, and the next Open removes it, so disk holds about 0.4 to 0.5 GB for a while [judgement].
- **No I/O in the tree.** Every read and append goes through the `Store` the engine passes in, as `Encode` writes through an `io.Writer`; `Merge` only reads. `TestArchTreePure` keeps `os`, `io/fs`, `path/filepath`, `syscall` and `time` out of the tree's non-test files.
- **Windows.**
  - Go 1.26 opens a file sharing read and write but not delete [checked: `syscall.Open` in `syscall_windows.go`]. So while the store is open no process can delete or rename it, the engine included [recall for the system's rule]. The layout never needs to: a store is never renamed, and is removed only at an Open, after the session that used it has closed it.
  - `ReadAt` and `WriteAt` on one handle run one at a time on Windows and in parallel on Linux and macOS [checked: `Pread` and `Pwrite` in `internal/poll/fd_windows.go` take the handle's read-write lock; `fd_unix.go` only counts the reference]. Concurrent history reads may wait on each other; slice 2 measures it, and the engine can open a few read handles if it matters [judgement].
  - The store is opened without append mode and appended with `WriteAt` at the recorded length, since `WriteAt` refuses a file opened for appending [checked: `go doc os.File.WriteAt`].
  - Opening for write, and the cut at Open (section 7), fail while another process holds the file without write sharing [recall]. The engine retries with the backoff of `RenameWithRetry`; if that fails, it rebuilds into a new generation.
  - A generation that `RemoveWithRetry` cannot remove is left for the next Open and listed as stale.
  - The cache is replaced through `WriteFileAtomicFunc` (temporary file, flush, `RenameWithRetry`, flush the folder). The engine reads it once at Open and closes it, so it holds no handle on it afterwards.
  - Nothing is memory-mapped.

## 5. Rebuild and its peak

`Merge(Empty(st), all)` would hold every entry at once, so the fresh merge at the year scale is a `Builder` over a new generation:

1. **Add.** The engine reads the merged segments in any order and passes their entries. The Builder writes each entry's row into a 16 MiB buffer [judgement] with a small index (node row, offset); when the buffer is full it sorts the index by node and appends one block per node. It keeps the node table, the segment table with raise-min-writer levels, the Bloom filter and each node's row count, and derives nothing.
2. **Finish.** It derives each node once from its chain with the slow path's function (steps 1 to 6), largest node first, filling the head, chunk and name tables. Then it runs steps 7 to 9 over node and head rows and returns a snapshot with an empty overlay.

Deriving each node once makes the result independent of the order of `Add` and keeps the cost linear, whatever order entries arrive in. Largest first puts the big working sets (about 12 MiB for the autosaved file [judgement]) where the head and chunk tables are still nearly empty.

**Peak** [judgement; the parts are section 2.3's rows; MiB at V = 1.2 million, D = 50,000 / 120,000]:

| Moment | What is alive | MiB |
|---|---|---|
| Add | node rows 12.3, segment rows 3.9, Bloom filter up to 4.0, row buffer 16.0 and its index 0.9, row counts 1.0, engine 10.7 | 48.9 / 51.6 |
| Finish, largest nodes | the above without the buffer; one node's working set up to 12; one block up to 2 | 46.0 / 48.7 |
| Finish, last nodes and steps 7 to 9 | final tables without the overlay 68.6 / 71.3; engine 10.7; one block 2; a node's working set and the folder walk 2 | 83.3 / 86.0 |

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: condition LR-17 asks this table for "the slow path on the autosaved file during a session". `BenchmarkTreeMemoryAt200k` measures it rather than estimates it [measured, two runs, Apple M4 Max, Go 1.26.0]: the session's peak, which the slow path on the file of 90,000 versions sets, is 83.47 and 82.90 MiB at 0.5 million versions and 91.95 and 91.16 MiB at 1.2 million by the owner's measure, the seen set at 48 bytes per segment and item 11 included, against limits of 77.69 and 79.15 MiB at 0.5 million versions and 75.59 and 76.19 MiB at 1.2 million. Before LR-17's working form (the note beside 3.2's "Cost") it was 94.33 and 93.94 MiB at 0.5 million and 101.06 and 100.04 MiB at 1.2 million. The Finish rows above count a node's working set of up to 12 MiB; the autosaved file's is now about 5.2 MiB, 90,000 rows of about 60 bytes [arithmetic].)*

So the rebuild peaks at about the steady state. During Add the engine's buffers for one segment come on top, as in every refresh: up to 32 MiB for a maximum-size segment (file and plaintext), typically under 1 MiB. Slice 4 counts them.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-4. The table has no row for `Spill`, which is routine: about 37 times a year (1.2 million rows at about 130 bytes each, 4 MiB per spill). With `hist` in the node row, a spill that appends blocks for 13,500 to 20,000 nodes copies nearly all 264 node pages, 10.3 MiB (13.0 at D = 120,000); its about 30,000 ids touch all 256 Bloom pages, 2.0 to 4.0 MiB; the blocks handed to `Append` come to 5.3 to 5.9 MB, and `Log.Append`'s one write needs a second buffer of that size; and the published snapshot, its overlay full, stays alive until the spilled one replaces it. That peaks at about 103 to 109 MiB at D = 50,000 and 108 to 114 MiB at D = 120,000 [judgement], over the 98 MiB share. So `hist` gets a table of its own (the note beside the node row), and a spill then copies about 2.1 MiB of `hist` pages; blocks go to `Append` in bounded batches; the table gains a `Spill` row; and section 8's run fills the overlay to its cap, spills while it holds the published snapshot, and samples inside `Spill`.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-13. "So the rebuild peaks at about the steady state" holds only at Open, when no snapshot is alive. A rebuild during a session, after an `ErrStore` (section 7), a removal of more than a quarter of the records, or accepting the folder (section 6), runs while the published snapshot and its pages stay alive (section 4; design 5.1's `Snapshot` never blocks): the old tree's 72.6 MiB, the `Builder`'s 72.6 at the end of `Finish` and the engine's 10.7 come to about 156 MiB at D = 50,000 and 161 at D = 120,000, and about 122 during `Add` [judgement]. Such rebuilds are rare, but that passes even the whole agent's 150 MiB. Condition [judgement; the option the review recommends]: a rebuild in a session first unpublishes, so `Snapshot` reports "rebuilding", M3 lets go of the snapshot it holds and waits, `Read` waits, and only the `Builder` is alive. The alternatives are to run it as `Close` then Open, or for the owner to accept about 156 to 161 MiB as an exception. The peak table and the benchmark add the case of a rebuild while the published snapshot is held.)*

**Time** [judgement]: about 4.2 s to read and decode 100,000 segments (9.1); appending about 200 MB, which is quick (proposer B measured 256 MiB appended in 85 ms); 1 to 2 s for Finish's 0.5 to 0.75 million block reads from the page cache; 1 to 2 s to derive and place. About 7 to 10 s single-threaded on the drafting machine.

**Open with the cache** (6.2). `Decode` reads the cache (about 65 MB) and rebuilds the hash indexes. The segments merged since the cache was written are then merged in steps of at most 16 records [judgement], each step's input dropped, since no reader exists yet. A step copies about 250 KiB per record it touches [judgement, for 1,024-row pages], so the copies alive beside its input stay under about 4 MiB, and Open peaks at about 87 / 90 MiB.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-18. Neither this peak nor item 11 of 2.3 counts the engine's full listing, which design 5.4 makes at Open and every 10 minutes, and which a refresh holds from its step 2 until the sentinel and presence checks of its step 8, across the merge (design 5.3). As `[]store.Item` (a 39-byte name, a size and a time each), 120,000 items (100,000 segments and 20,000 packs) held about 11 MiB, and a map by name for the sentinel about 6.3 to 6.7 MiB more [measured by the review's cost lens and its skeptic]. So a refresh with a full listing peaks at about 100 to 105 MiB, and Open at about 104 / 108; at 380,000 items the listing alone is about 48 to 52 MiB. Slice 4 lists and checks one shard at a time, which `store.List` already allows (about 470 items, some 45 KiB, alive at once); otherwise it counts about 18 MiB in M2's peak and in its benchmark.)*

**A large arrival in a session.** The published snapshot stays alive during a `Merge`, so a merge's copies add to it: about 4 MiB per 16 records, and up to about 45 MiB for an arrival that changes most pages in one call [judgement; proposer B's figure]. Slice 4 should merge a large arrival in steps of 16 records and publish each step, writing the refresh's refused facts, seen set and own record for all of its segments before the first step; the cache may already lag the seen set (6.2), so a crash in between only means Open merges those segments again [judgement; slice 4's design decides]. M3 must not hold a snapshot across refreshes, since a held snapshot keeps every page a catch-up changes. Slice 2 measures both cases (section 8).

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-2. Steps of 16 records, each published, split segments, with two effects. (a) A reader can plan from half a unit: a move of a collapsed file is written in one segment and one unit with discards of its group's other members (the M2R-3 note beside design 4.2), and a step that ends between them publishes a conflict copy nobody made, which `SplitBatch` keeps units whole to prevent (design 4.6). (b) `Close` between two steps cancels the refresh (design 4.2) and then writes the cache from the published, partial snapshot (section 7), after the seen set already names every segment of the arrival; if the cache key or the seen set counts a segment of which the snapshot holds only some records, the next Open finds nothing to merge for it, and its other records stay out of the tree until some rebuild. The reassurance above covers a crash, not `Close`. So: a published step ends only at a segment boundary (Open's catch-up, which is neither published nor encoded, may still split segments); the cache key lists only segments the encoded snapshot holds in full, and `Close` never encodes a snapshot that holds part of a segment (or the tree records how many of each segment's records it holds); and a test closes between two steps of a large arrival, reopens, and checks that every version is present. Residual [judgement, found in applying the review]: a step is then at least one whole segment, so a large segment, such as an import, is merged in one call, and its copies are bounded by the pages it touches (up to about 46 to 54 MiB, LR-22), not by 16 records.)*

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-22. By this layout's page sizes, a snapshot held through a large arrival keeps about 46 to 54 MiB of copied pages, not "about 45": 10,000 records on random nodes touch all 264 node pages (10.3 MiB), all 217 head pages (20.3), all 245 chunk pages (11.5) and the head and chunk indexes (4.0), with up to about 7.6 MiB of node-index and folder-index pages when new names arrive; 1,000 random records already touch about 98% of the node pages. Publishing in steps bounds only the engine's own copies, and "M3 must not hold a snapshot across refreshes" does not cover one refresh that publishes hundreds of steps. So the peak table gains the held-snapshot case at about 46 to 54 MiB, and M3's rule is stated in published steps: M3 takes the snapshot again whenever a newer one is published, or plans from one taken after the refresh; otherwise the case is budgeted.)*

## 6. Removal

`Input.Remove` names segments (3.1, 3.2). The merge:

1. marks their segment rows removed;
2. finds what they held: heads by a scan of the head table (about 1 ms), overlay rows by a scan of the overlay, store rows by one `Scan` in file order (about 0.1 s from the page cache at the year scale, under about 1 s cold from a solid-state disk [judgement]), and the extra-holder table;
3. drops each version whose every holder is removed: from the heads, from the overlay, or with a tombstone when its row is in the store; a version that keeps a holder takes the smallest remaining one as its `Home`;
4. derives every node that lost a version again with the slow path, reruns steps 7 to 9 for the folders touched, and recomputes `MaxRaiseLevel` from the remaining segment rows.

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-1. Steps 2 to 4 handle versions only, but a removed segment can hold discards, which are not versions (design 3.3 step 1), and design 3.6 removes "the entries" of removed segments. Example: file node n has heads p1 (the winner) and p2; a thief holding the old key writes segment S with one discard of p1, merged before this device sees the key replacement, so p2 shows at the plain name. After the unlock S is refused and removed, but n lost no version, so it is not derived again, p1 keeps its discarded flag, and the thief's change stays shown, which reversal (design 7.5) exists to undo; a device that refused S at first sight shows p1. So read "entry" (a version or a discard) for "version" throughout this section and in 2.2's small tables: discards get holders, duplicate detection and tombstones, keyed by their own record ids; a removed segment's waiting discards leave the waiting table; and step 4 derives again every node that lost a version or a discard. `TestMergeRemovalEqualsFresh` adds a removed segment that holds only a discard of a winner.)*

*(Note beside the original, 2026-12-10, by an agent for the main Claude session: as built in slice 2 (commit `9e1bb73`, `Merge` and `merger.findAffected` in `internal/tree/merge.go`), the steps run differently, with no tombstone (the note beside 2.2's small tables that follows LR-19's). Step 1 is as written, and the removed segment's row also leaves the segment index. Step 2 is one `Scan` of the store and a look at each overlay block, which marks every node holding a row of a removed segment, a discard's row included; no scan of the head table or of the extra holders is needed, since every head's row is in the store or the overlay too. Step 3 is done by step 4: each marked node is derived again by the slow path from its chain, which leaves out the rows of removed segments, so a version or discard that another segment still holds stays, with the smallest remaining holder as its `Home`, and one that no remaining segment holds is gone. Step 4 is as written, `MaxRaiseLevel` included. A removed segment merged again takes a new segment row and holds only what came again, so "its tombstones go" has nothing left to do. Condition LR-1 holds: a discard leaves with its segment as a version does, a node is derived again whether it lost a version or a discard, and its waiting discards and extra holders are derived again from the remaining rows and replace its old lists. `TestMergeRemovalEqualsFresh` checks the removed segment that holds only a discard of a winner, which stops applying, and, since this note, one that holds only a discard whose target has not arrived, which leaves the waiting discards, so the target is kept when it arrives; with rows of removed segments kept in chain reads (the test's "Break it by" change), each fails.)*

The Bloom filter is left as it is: a stale "maybe" costs a read. Each touched node is derived from its remaining rows with the Builder's function, so the result equals the fresh merge of the smaller set; `TestMergeRemovalEqualsFresh` checks it with every row in the store. A segment judged again and accepted (M2-D28) is merged again, and its tombstones go. Accepting the folder (7.7 step 5), or a removal of more than a quarter of the records [judgement], is a rebuild instead. `Scan` reads frames in order, which the cut at Open makes safe: no torn frame ever lies before the end of the store (section 7).

## 7. The cache file

- **Holds** the key (6.2's fields, M2R-53's code version, and the store's generation and length); the node, head, chunk, object and segment rows; the name arena without the names nothing uses; the folder index; the Bloom filter; the overlay rows, so a cache write never forces a spill; the small tables. Not the hash indexes, which `Decode` rebuilds, and no store row.
- **Size** [judgement]: 10.8 (nodes) + 21.3 (heads) + 12.0 (chunks) + 0.3 (objects) + 3.2 (segments) + 4.6 (names) + 3.5 (folder index, full pages) + 2.1 to 4.2 (Bloom filter) + up to 4.2 (overlay) + up to 2.1 (small tables): 64 to 68 MB at D = 50,000, about 3 MB more at 120,000. M2R-39 estimated 90 MB or more for a cache holding every row.
- **Decode** reads no store block. It refuses with a typed error, and never panics, on: a total over `max`; a count over its cap (nodes and heads 2^25, chunks 2^26, objects and segments 2^24, the name arena 2^30 bytes, folder entries 2^25, the Bloom filter and the overlay 64 MiB each); a row number, name offset or chunk range out of range; undefined flags; a head not in its node's head list, or a winner not among its heads; a rendered parent that is not a folder, the root or `Recovered`, or a cycle of them; folder entries unsorted or disagreeing with their nodes; a block reference past the key's store length or longer than `MaxBlock`; an overlay row the row decoder refuses. A page is allocated only after its bytes are read, so a false count allocates nothing.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-9. `Decode` also refuses a repeated id in any indexed table (row 1, `Recovered`, has no id and is left out), which would leave the rebuilt hash index pointing at only one of the rows, and checks a block reference by where its frame ends, not where it starts, against the key's store length. Section 2.4 has the block decoder's checks.)*
- **Written** by `SaveCache` through `WriteFileAtomicFunc`, after `Log.Sync`: after a refresh, when 2,000 segments [judgement] were merged or a spill happened since the last write, and not within an hour of it; at Close, when 200 segments [judgement] were merged or a spill happened since. At the design's 100,000 segments a year that is about weekly for an agent that runs for weeks (about 10 MB a day [judgement]) and daily for one restarted daily (about 65 MB a day); either is far below the gigabytes a day M2R-39 warns of. The store adds about 0.6 MB a day.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-2. The key lists only segments the encoded snapshot holds in full, and `Close` never encodes a snapshot that holds part of a segment (section 5).)*
- **After a crash,** Open cuts the store back to the length the cache names (what follows was appended after that write, and nothing refers to it), then merges the segments since: at most 2,000 segments and an hour's arrivals, in under about 2 s [judgement].
- **A rebuild** (section 5) follows, as 6.2 says, from a cache that is missing, does not decode, fails its hash, or whose key differs (retirements, counting runs, refused-version map, profile, Unicode tables, the tree's code version); also from a store generation that is missing or shorter than the key's length, and from any `ErrStore`. After an `ErrStore` from a query, the engine rebuilds at its next refresh [judgement].
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-10. Neither this layout nor the design says what the `Builder` does with a seen segment that has left the folder, and this layout adds rebuilds the design did not have. Skipping the segment drops its versions, so an older version can become a head again, and since the segment stays in the seen set, no refresh merges it when it returns [judgement]; failing makes the vault unreadable, over one damaged block, until it returns. So: a rebuild records the seen segments it could not read, counts them as not merged (they stay out of the cache key), and merges them when they are delivered again; a rebuild that an `ErrStore` asks for waits while any seen segment is missing, the device keeping the old snapshot meanwhile, with errors only for the damaged nodes; and a rebuild, a removal or any change to the key's inputs forces the next cache write, which "Written" above counts only for merged segments and spills, so that Opens do not rebuild again from the old cache.)*

## 8. Measurement at slice 2's exit and what is cut next

**`BenchmarkTreeMemoryAt200k`** in `internal/tree`, the tree's part of 9.5's `BenchmarkMemoryAt200k`, which slice 4 keeps in `internal/engine`:

- **Data.** A seeded generator makes 200,000 files in 20,000 folders and a year of 100,000 segments from three device tags in 9.3's mix: a 10,000-file import, office edits, one file autosaved every minute, renames, deletes leaving 50,000 and then 120,000 deleted nodes, about 1% concurrent edits, and some discards. That is about 1.2 million versions; a second case stops at 0.5 million.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-24. These figures cannot all hold. Each of the autosaved file's about 125,000 versions names the one before, an id the writer must already hold (design 4.2), so they need about 125,000 segments by themselves, more than 100,000; design 9.3's own mix comes to about 246,000 to 378,000 segments a year without M3's quiet window; and 1.2 million versions over 100,000 segments is about 10 per segment, where 9.3's segments carry one or a few. Which figure the generator breaks moves the result by up to about 19 to 37 MiB, at about 138 bytes per segment (LR-14). The generator's figures are stated so that they agree, for example S from 9.3's mix with M3's window, or the autosave's versions in segments of their own with S raised to match, and the segment curve of LR-14 is run.)*
- **Run.** Build with the `Builder` over a temporary-file store (test files may use `os`); encode and decode; then 2,000 incremental merges with late arrivals, which fill the overlay.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-4. 2,000 merges of 3 to 10 records each add about 0.8 to 2.6 MB of rows, under the overlay's 4 MiB cap, so this run never spills. It merges until `OverlayBytes()` reaches the cap, holds the published snapshot, spills, and samples inside `Spill` (LR-15).)*
- **Report**, after `runtime.GC` and `debug.FreeOSMemory`: live heap in total and per table (a test-only accounting method); the store's and the cache's bytes; reads per merge. The seen set is added as arithmetic (100,000 times 96 bytes) until slice 4 measures it.
- **Fail** (`b.Fatal`) above 98 MiB, after Open and at the peak. Expected [judgement]: 81 to 86 MiB.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-23. The run measures a more compact state than 2.3's table: after `Encode` and `Decode` the folder index is in full pages (3.5 MB, section 7) where 2.3 counts it 60% full (5.61 MiB); chunk ranges are not yet fragmented; the overlay stays under its cap; and item 11's 1.5 MiB is not added, so for what is measured the expected 81 to 86 MiB is really 79.5 to 84.5. The fail quantity is not fixed either: a process total includes the generator's records, and a sum over tables misses whatever no table holds. So the run fails on live heap after a forced collection less a baseline taken before the build, with the generator streaming its segments, and reports the sum over tables beside it, any gap being memory no table tracks; it also measures after a simulated long session with no new decode (folder pages split, chunk ranges reused, overlay at its cap); and it adds item 11 as arithmetic until slice 4 measures it.)*
- **Peak.** The run samples live heap at the Builder's phase boundaries, every 10,000 nodes of Finish, and through Open's catch-up of 10,000 records in steps of 16. A second case holds one older snapshot through a 10,000-record catch-up merged in one call and reports, without failing, what that adds.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-15. Samples taken between calls, after a forced collection, cannot see section 5's transients: between catch-up steps the previous snapshot and the step's input are already unreachable, the largest node's working set is freed before the first 10,000-node sample, and `Add`'s buffer may already be flushed at its phase boundary. So "Fail ... at the peak" reduces to the steady-state check, which still stands. Each sample is taken while its transient is alive: the benchmark keeps prev and the step's input reachable until after the sample, and a test-only hook in `internal/tree` (a function variable that only tests set), called inside the slow path after a chain is decoded, inside `Finish` after the largest node, inside `Merge` before it returns and inside `Spill` after the blocks are built, forces a collection and records `/gc/heap/live:bytes`. The run fails on the largest value recorded, and the history benchmarks report their working sets too.)*

**History benchmarks,** each with rows in the overlay and in the store, from the page cache and from a newly opened file, reporting time and bytes read per call: `Descends` with b 1, 10, 1,000 and 100,000 versions back, and false; `Version` of a non-head; `History`; the slow path on the autosaved file; `Spill`; `Encode` and `Decode`; removal of 1,000 segments. Once before M2's exit they also run on a Windows machine: concurrent readers on one handle, and removing an old generation while a scanner may hold it.

**Slice 4.** 9.5's `BenchmarkMemoryAt200k` measures the engine with its real seen set and the inline-table cache full. Question for the main session: since the share already sets aside 8 MiB for that cache, does it fail above 98 MiB or above 106 MiB?

*(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-21. Either way the limit keeps a margin for the memory live heap does not count: 98 MiB less that margin in slice 2, and, if 106 is chosen, 106 MiB less it here, never 106 alone (the note beside section 1's "What the budget counts").)*

**If it is over, cut in this order** [judgement for each saving]:

1. Heads' chunk lists to the store, keeping a 20-byte entry per chunk (chunk-id prefix 8, object row 4, offset 4, plain length 4) for dedup and 5.7's presence check: about 9 MB; `Entry` and a dedup hit then read one block.
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session: built by the main session's decision D1 of 2026-12-10, in the commit that adds this note. The history already held every put's chunk list (L-8), so the block format is unchanged. In memory each entry keeps the 20 bytes above, the location in the plain length's spare bits, and 4 more: the head row whose list holds it; and each head keeps, in a table of its own as `hist` is (LR-4), the block that holds the row of the put whose list it takes, 8 bytes. Why [judgement]: an entry must lead back to its head, whose content home gives a dedup location its key id and, for location 0x02, its segment, and whose put's row the confirming read must find; and "a dedup hit then reads one block" holds only if the block is named, since a renamed file's put row lies in an older block than its node's newest. `Chunk` takes the entries whose 8-byte prefix matches, least location first, and confirms each against the whole id in its head's block, so a hit reads one block and two ids that share a prefix never give a wrong dedup; it now returns an error. Memory can no longer compare chunk lists for step 6's groups (F-204), so the merge derives them from whole lists, the fast path reading one block for each group of heads in memory whose lists tie with a new head's on the prefixes, and stores them in the order of each node's list of heads, with a mark on each group's first head; the queries read groups from there, reading nothing. `Heads` reads one block per head with a chunk list, which the engine's `Entry` of a head needs; `HeadSetDigest` of a live node, `Objects` and `Using` read nothing. The cache's head rows gain the block (104 bytes), its chunk rows take 20 bytes, and `CodeVersion` is 2; the golden listing of version 2 is byte for byte version 1's. Measured with `BenchmarkTreeMemoryAt200k`, before at commit `6541bd6` and after, one run each on an Apple M4 Max with Go 1.26.0 [measured]: chunk rows 11.02 to 5.51 MiB at 0.5 million versions and 11.06 to 5.53 MiB at 1.2 million, the blocks' table 1.69 MiB, so the live heap fell by 3.81 to 3.87 MiB at every steady point of both checked cases: about 3.8 MiB against this item's "about 9 MB" (8.6 MiB) and the 6.4 MiB the benchmark's author estimated, which by its size is the 20-byte entry alone [judgement]. Both checked cases are still over their limits. `BenchmarkTreeHistory`: a dedup hit takes 1.0 to 10 µs from the page cache (14 to 29 ns before), `Heads` of the autosaved file 65 to 85 µs (two blocks of up to 1,024 rows), and the cache is 4.96 MB smaller at both scales.)*
2. The seen set's SHA-256 and previous hash back to the `seen/xx` files, read for walks and the fork rule (slice 4): about 4.6 MiB.
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session: decided as the plan for slice 4, not a fallback, by the main session's decision D2 of 2026-12-10, which answers LR-14's question to it; the slice 4 plan's decision Q4 had kept cut 2 as a prepared fallback. In memory each seen row keeps the object id, the SHA-256's first 16 bytes (F-012), and the rest of the 88-byte row of the LR-16 note beside 2.3 without the other 16 bytes of the SHA-256 and the 32-byte previous hash: 40 bytes, plus the 8-byte index, so 48 bytes per segment [judgement] until slice 4 builds and measures it. Walks and the fork rule read the hashes from the `seen/xx` files. Against item 10's 96 bytes per segment, that is 4.58 MiB less at 100,000 segments [arithmetic].)*
3. Deleted nodes out of memory, except folders kept for children: 2.3 to 5.5 MiB.
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session: built by the main session's decision D1 of 2026-12-10, in the commit that adds this note. What leaves memory: a deleted node that is no folder (a file, or a node whose kind is not known yet), whose chain is all in the Store, and that no row in memory names (no head row as its node or parent, no kept placement, rendered parent, folder entry or overlay block). Its node row and `hist` value become an entry of 24 bytes in a directory sorted by node id, in pages of 4 KiB: its id, and its newest block with its kind in the length field's two spare bits; its pending names, waiting discards and extra holders go with it, since deriving it again gives them. Every deleted folder stays [judgement]: step 7 keeps it for a child that comes to it, from its kept placement, which `Node` also shows as `NodeView.Parent` and `Name`; bringing one back would need a read where `Node` returns no error. In the benchmark's workload every deleted node is a file. When: `Finish` takes such nodes out before it places the folders, numbering the other rows down in place, and `Encode` writes them to a new section of the cache after the node rows, so a node a merge deletes leaves memory once its rows are spilled and the cache is read back; a merge takes none out. A merge that touches such a node, by a record of its own, a record that names it as a parent, a removal of a segment that held one of its rows, or a change to its refused versions, brings it back to the node table with the row its entry keeps, and derives it, or places the child, as before; no reading is needed to bring it back, only to derive it. The lookup by id is exact, the node index first and then the directory, so a merge never takes a deleted node for one it does not hold, and the Bloom filter of record ids is unchanged. `Node` and `Canonical` answer from the entry, reading nothing; `Heads`, `HeadSetDigest`, `Present`, `Version`, `Descends` and `History` read the chain from the entry's block, as they read a deleted node's in memory. `Decode` refuses a directory out of order or holding a node twice, an entry with the root's id or a node row's, of a folder or an undefined kind, or naming no Store block within the key's `StoreLen` and `MaxBlock`. `CodeVersion` is 3; the golden listing of version 3 is byte for byte version 2's. Measured with `BenchmarkTreeMemoryAt200k`, before at commit `b52416d` and after, one run each on an Apple M4 Max with Go 1.26.0 [measured]: the live heap fell by 0.77 to 0.82 MiB at every steady point at D = 50,000 (the case of 0.5 million versions) and by 1.80 to 1.88 MiB at D = 120,000 (the case of 1.2 million and the segment curve), against this item's 2.3 and 5.5 MiB: about a third, since the directory keeps 24 of the 40 bytes the row and `hist` took, so that `Node` and the listing answer and a merge finds the chain without a read, and the node-id index, which the item's 48 bytes include, frees nothing at these counts (the note beside 2.3's table). An earlier run of the change measured 0.76 to 0.78 and 1.82 to 1.88 MiB. Both checked cases are still over their limits. `BenchmarkTreeHistory`: every query and merge reads what it read before; `Node` of a deleted node takes 64 ns (40 before) and of a node the snapshot does not hold 49 ns (10), a search of the directory; `Heads` of a deleted node 1.3 µs (1.2) and a late edit of one, which brings it back, 106 µs (97), each with the one read it had; the cache of 1.2 million versions is 1.8 MB smaller. Entries of 16 bytes, the id's first 8 bytes with the block, would save 8 bytes more a node, 0.38 MiB at D = 50,000 and 0.92 MiB at D = 120,000 [arithmetic], but `Node` and the listing would then read a block to confirm the id [judgement: not built].)*
4. The overlay's cap from 4 to 1 MiB: 3 MiB, at about four times as many spills.
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session: built by the main session's decision D1 of 2026-12-10, in the commit that adds this note. The tree exports the cap as `OverlayCap`, 1 MiB, and the engine spills at once a merge brings `OverlayBytes` to it, in Open's catch-up as in a refresh [judgement: at Open nothing is published, but without it a catch-up of more than about 8,000 records would hold the overlay past its cap until the first refresh]; no code of the tree changes but the constant. `BenchmarkTreeMemoryAt200k` now spills so, with the published snapshot held in the session, and merges the records it merged before, until the rows merged since Open come to the old cap's 4 MiB, so that the two runs differ only by their spills: four, one in the catch-up, two in the session and the checked one, where there was one. Measured before at commit `4a7235c` and after, one run each on an Apple M4 Max with Go 1.26.0 [measured], at 0.5 and 1.2 million versions: the live heap 3.65 and 3.79 MiB lower after the session and 1.19 and 1.26 MiB lower after the catch-up, and level after the spill; by the owner's measure, M2 after the session 81.74 to 78.80 and 89.37 to 85.52 MiB, the session's peak 98.80 to 95.51 and 106.24 to 102.64 MiB, and the spill's 86.41 to 81.01 and 92.88 to 87.89 MiB. The store grew 0.25 and 0.35 MB more over the same rows, since a node touched in two periods between spills gets a block for each. `BenchmarkTreeHistory`'s `Spill` of an overlay at its cap took 1.72 ms (5.74 at 4 MiB), so four spills take about 6.9 ms where one took 5.7 [measured once each], and its working set fell from 8.48 to 5.14 MiB. Each spill also lets the next refresh write the cache (section 7, "Written", at most hourly), and by LR-4's figures a year's spills go from about 37 to about 149 [arithmetic]. Both checked cases are still over their limits.)*
5. Heads' modified time to the store: 1.7 MiB.
   *(Note beside the original, 2026-12-10, by an agent for the main Claude session: built by the main session's decision D1 of 2026-12-10, in the commit that adds this note. The history already held every put's modified time (2.4), so the block format is unchanged. A head row in memory holds no modified time: 88 bytes, not 96 (the note beside 2.2's head row). Every head with content, a put or a move whose content is known, now names its content block in the table of cut 1, the block that holds the row of the put whose content it takes, where before only a head with a chunk list did; that table already had 8 bytes for every head row, so this costs no memory. `Heads` of a live node reads that block, once for all the heads whose rows it holds, checks that it holds the put the head names (by version id and `Home`) with the content memory keeps of the head (node kind, size, executable bit and chunk list), and takes the modified time from that row. A content block that names another block, which `Decode` cannot see since it reads no block, makes `Heads` return an error wrapping `ErrStore`, never another version's time; `Decode` refuses a head with content and no content block, and a content block on a head with none (a delete head, a move whose content waits). Nothing else reads a head's modified time: `Version`, `History` and `Heads` of a deleted node take it from rows of the history, as before; the group key leaves modified times out (F-204); and the fast path, which seeds rows from the heads in memory, puts each seeded put in its head's content block, so that a new head that takes its content names that block, and gives no seeded row a modified time, since it writes none. The engine of slice 4, as `docs/plan-m2-slice4.md` plans it, reads no head's modified time [judgement, from reading the plan]: its `Entry` (the plan's 2.2) has none, the plan names no call of `Heads`, and every modification time it compares is that of a file in the vault folder (the seen row's 32-bit check of S4-6, key files, unread segments, misnamed files), as is the one the commit path compares before it reuses a pack (design 4.4, slice 5). The reader left is `VersionView.Modified`, through `Heads` and `Version`, for M3, which has no design yet [judgement]. The cache's head rows take 96 bytes, not 104, and `CodeVersion` is 4; the golden listing of version 4 is byte for byte version 3's. Measured with `BenchmarkTreeMemoryAt200k`, before at commit `28908a5` and after, two runs each on an Apple M4 Max with Go 1.26.0 [measured]: head rows 20.25 to 18.56 MiB in every case, against this item's 1.7 MiB, and no other table moved; the live heap fell by 1.64 to 1.71 MiB at every steady point of both checked cases and of the segment curve (the mean of the two runs each); by the owner's measure M2 at the checked steady points fell by 0.51 to 3.17 MiB on the same means, the runs' noise included; the cache is 1.76 MB smaller at 0.5 million versions and 1.77 MB at 1.2 million. Both checked cases are still over their limits. At 0.5 million versions, one run was under its limit at every steady point and over only at the peaks of the catch-up and of the session; the other was over at the point after the catch-up and at the peaks of the catch-up, the session and `Spill`. At 1.2 million both runs were over at the points after the catch-up, the session and the spill and at the peaks of the catch-up, the session and `Spill`, and one run at `Finish`'s peak. `BenchmarkTreeHistory`: `Heads` of a folder takes 0.91 µs with one read of 125 bytes from the page cache and 2.8 µs from a newly opened file, where it took 0.18 and 0.72 µs and read nothing [measured once]; every other query and merge read the blocks and bytes it read before.)*

Then the owner hears the measured number (9.6). If start-up time or the copies of section 5 measure too high: pages of 256 rows, which copy a quarter as much per change, or an Open that merges in place into pages nobody else holds yet.

## 9. Risks and what was not checked

**Risks.**

- **API change.** M3 and the engine must pass the node to version queries; M3's state table already keeps a node id beside each base (design 7.2.1). If the review keeps queries without the node, the fallback is a sorted index of 12 bytes per version: 14.4 MB at 1.2 million, leaving about 1 to 4 MiB of margin [judgement].
- **The fast path and the slow path differ.** A version could then wrongly become a head or stop being one, which hides data or brings it back. Guards: the tests of 3.5, run with no spill, a spill after every merge and random round trips, compared query by query with the Builder; and the switch that runs both paths.
- **The autosaved file.** A slow path or a false `Descends` on it reads about 17 to 20 MiB (about 6.5 ms from the page cache [measured by proposer B]) and needs about 12 MiB of working memory [judgement]. Out-of-order delivery makes a late arrival on it cost that once per `Merge` call.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-17. The 6.5 ms is the read alone. Deriving the node takes longer, and its working memory, about 8 to 20 MiB by the review's measurements, depends on the slow path's form (the note beside 3.2's "Cost").)*
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: with LR-17's working form (the note beside 3.2's "Cost"), a slow path or a false `Descends` on `BenchmarkTreeHistory`'s autosaved file of 125,000 versions reads its chain once, 15.9 to 16.0 MB in 134 or 135 reads, takes about 37 ms from the page cache and holds about 8 MiB of working memory, about 64 bytes a row [measured, one run, Apple M4 Max, Go 1.26.0]; before it, about 80 ms and up to 21 MiB.)*
- **Held snapshots** keep up to about 45 MiB of page copies through a large catch-up [judgement] (section 5).
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-22. About 46 to 54 MiB by this layout's page sizes, and M3's rule is restated in published steps (the note beside section 5's "A large arrival in a session").)*
- **Long sessions.** Head slots and chunk ranges are reused, but the names of renamed heads stay in the arena until the cache is next decoded, and old generations stay open until Close.
- **Disk.** About 200 to 250 MB of store a year at this scale, plaintext names included; about twice that between a rebuild and the next Open.
- **Removal reads the whole store:** about 0.1 s warm, longer from slow or network disks. Acceptable because removal is rare; accepting the folder is a rebuild.
- **Trust.** The store is trusted as the cache is (6.4): a process that can write the state folder can change what the tree shows. CRC-32C finds damage, not tampering.
- **Windows.** Reads on one handle wait for each other; a scanner can delay the removal of an old generation, or make a reopen fail, which costs a rebuild.
- **The share itself** is [judgement]: M3's 44 MiB comes from spike (c)'s 229 bytes per entry. If M3 measures more, the margin shrinks one for one.

**Not checked.**

- No merge, page, store, spill, Builder or Decode code was written. Every size is arithmetic over field widths, backed by proposer B's prototype of the tables (filled with random bytes, with no merge) and this draft's re-measure of the row pages and of a Bloom filter.
- [judgement]: the counts of folders, deleted nodes, heads and names; the workload mix; the per-node working set; the copies per step; store and cache sizes; write volumes; every time.
- [recall]: Windows' rules for deleting, renaming and reopening a file another handle holds; how scanners open files; the collector's headroom and memory limit; the `runtime/metrics` names the benchmark reads; cold read latency; that the collector skips objects without pointers.
- Cold caches, Linux, Windows and slower machines were not measured.
- M3's needs are inferred from the main design's 7.2 and 7.2.1; no M3 design exists.

## 10. Decisions for review

- **L-1. The layout.** In memory, only the live tree; the row of every version, heads included, in the append-only store, one chain per node. Departs from M2R-11's remedy, which keeps non-head rows "in the cache file" and the 14-byte index of every version in memory. Proposed notes beside the M2R-11 notes of 3.3 step 10, 3.7 and 12 (slice 2), and beside 9.6's "Memory over budget".
- **L-2. No index of every version.** A Bloom filter answers "absent" without a read, and the version queries take the node: `Present`, `Version`, `Descends` and `History` in the tree; `Entry`, `Content` and `SealedByThisDevice` in the engine. `Heads` and `HeadSetDigest` return an error. Fallback if refused: section 9, first risk. Notes beside 3.2 and 5.1.
- **L-3. Rows hold only what the record fixes.** Heads, counted bases, placement-since, a move's content and `Home` are derived: on the fast path from the heads in memory, on the slow path from the node's rows with the Builder's function. Note beside 3.6.
- **L-4. A move whose chain reaches an id that is not a version of its own node waits,** whether the id is absent or another node's (section 3.1). Notes beside 3.3 step 3 and beside proposed F-202; the independent decoder's tree follows; `doctor` lists such records from its own pass.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-6. A second rule changes the same way: a base that names a refused version of another node is ignored, so step 2's replacement uses only map entries whose node is n, in step 2, in step 3's refused-base case and in `Descends` (section 3.1). Proposed: notes beside design 3.3 step 2 and beside proposed F-200; the independent decoder's tree follows.)*
- **L-5. Errors.** `Merge`, `Spill`, the `Builder` and the store-reading queries return errors wrapping `ErrStore`. prev is unchanged; the engine does not publish and rebuilds into a new generation; after a query's error it rebuilds at its next refresh. Note beside 3.2.
- **L-6. The store** is a `state.Log`: CRC-32C frames; cut at Open to the length the cache names; within a session never rewritten, cut, renamed or removed; old generations closed at Close and removed at the next Open. Notes beside 6.1 (the API), 6.2 (a row for `tree.store-<generation>`) and design 8.6 (it holds names).
- **L-7. Deleted nodes** keep only their node row and, for a folder, the placement recorded when it became deleted; their heads are read from the store, and `NodeView` of a Deleted node carries no heads.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-3. The slow path derives that placement, and the deleted node's kind, from the chain when the node becomes Deleted, not from the heads it had then (section 3.1).)*
  *(Note beside the original, 2026-12-10, by an agent for the main Claude session: since cut 3 of section 8 (the note beside it), a deleted node that is no folder and that no row in memory names keeps not even its node row: a directory entry of 24 bytes, its id, its newest block and its kind, from which `Node` answers and the history queries read its chain. A deleted folder keeps its node row and its placement, as written here.)*
- **L-8. The store keeps every put's chunk list,** so `Entry` and `Content` of a non-head read the local store, not the vault segment, and a head that comes back after a removal has its list at once. Notes beside M2-D50 and 5.7.
- **L-9. The fresh merge is a Builder:** `Add` appends rows grouped by node through a 16 MiB buffer; `Finish` derives each node once, largest first, then runs steps 7 to 9. Note beside 3.2.
- **L-10. Removal** reads the store once in file order; accepting the folder, or removing more than a quarter of the records, is a rebuild.
- **L-11. The cache** holds the in-memory tables and the overlay, about 64 to 71 MB. It is written after `Log.Sync`: after a refresh when 2,000 segments were merged or a spill happened since the last write, at most hourly; at Close when 200 segments were merged or a spill happened. Refines the M2R-39 note beside 6.2.
- **L-12. Steps, not smaller pages.** Pages stay 1,024 rows (3.6). Open merges what came after the cache in steps of at most 16 records; slice 4 merges a large arrival in such steps and publishes each, after writing the refresh's refused facts, seen set and own record [judgement; slice 4 decides]. M3 must not hold a snapshot across refreshes.
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-2. A published step ends only at a segment boundary, and `Close` never encodes a snapshot that holds part of a segment (section 5).)*
  *(Note beside the original, 2026-12-09, by the main Claude session: layout review condition LR-22. M3's rule is stated in published steps: M3 takes the snapshot again whenever a newer one is published, or plans from one taken after the refresh (section 5).)*
- **L-13. `TestArchTreePure`:** no non-test file of `internal/tree` imports `os`, `io/fs`, `path/filepath`, `syscall` or `time`. So 2.1's "no I/O and no clock" is tested, not only stated.
- **L-14. Slice 2's exit.** `BenchmarkTreeMemoryAt200k` fails above 98 MiB, the seen set counted as arithmetic; the history and peak benchmarks report; section 8's cut order applies. Notes beside 9.5 and 12. One question for the main session: slice 4's limit with the inline-table cache full, 98 or 106 MiB (section 8).

## 11. Sources and limits

- **How this layout was chosen.** Two independent proposals were drafted for this review by agents on 2026-12-09 and handed to this writer as structured text; they are not in the repository. This layout is proposer B's (the live tree in memory; an append-only, node-grouped store of every row; no index of every version; node-taking queries; the Bloom filter; the field tables and the measured table sizes). From proposer A it takes: `TestArchTreePure`; a fresh merge that derives each node once whatever the input order (A's bucketed builder, here with the store as the buckets and the largest node first); the deleted folder's placement recorded when it becomes deleted, so steps 7 to 9 never read; `Stat` without an index by rendered name; a CRC per block rather than a SHA-256; the checked Go facts on Windows sharing and on per-handle reads, and on size classes; the rule that no output depends on row numbers, with tests comparing every query; the rebuild after a query's error; the count-based cache write; and the question of the slice-4 limit. Changed here from both: the F-202 rule (L-4), which B's node-scoped lookups need and B did not state; the cut at Open, which makes `Scan` safe; the pending names' record of who names them; `SealedByThisDevice` taking the node; the bounded steps of section 5.
- **Read.** The M2 design: section 0 and its words, 1.4, 2.1, 3.1 to 3.7, 4.1, 4.2, 5.1 to 5.3, 5.7, 6.1 to 6.4, 8.4, 9.1 to 9.6, 11.4 to 11.6, 12, 13.1, and section 14 by search, with every 2026-12-09 note beside them. The working tree also held five uncommitted slice-1 notes, none about the tree. The delta check: its header, verdict, conditions M2R-11, M2R-38, M2R-39 and M2R-53, the rescue table with M2R-11's row, and what it did not check. The main design by search only: 7.1's heads paragraph and 7.2.1's mirror state table. The specification by search only: F-202's draft text. `CONTRIBUTING.md` on correcting design documents. Code: `internal/format/record.go` (types, caps, chunk-entry checks, the size check), the size constants of `pack.go` and `segment.go`, `internal/seal/aead.go` (the overhead), `internal/wire/object.go`, `internal/names/names.go`, `internal/platform/atomic.go` and the rename files, `internal/tree/doc.go`, `internal/state/doc.go`, `internal/archtest/edges.txt` and its test list. Go 1.26.0 source: `syscall/syscall_windows.go` (the share mode of `Open`), `internal/poll/fd_windows.go` and `fd_unix.go` (`Pread`, `Pwrite`), `internal/runtime/gc/sizeclasses.go`; `go doc os.File.WriteAt`.
- **Measured here.** A throwaway Go program outside the repository (Go 1.26.0, Apple M4 Max, macOS 26.7.3) allocated pages of 1,024 rows of 40, 96, 48, 32 and 88 bytes at section 2.3's counts and read the heap after `runtime.GC` and `debug.FreeOSMemory`. Each table cost its arithmetic within 0.01 MiB: 10.32, 20.35, 11.49, 3.07 and 8.43 MiB. A blocked Bloom filter (512-bit blocks, 7 probes, 14 bits per id) cost 1.75 bytes per id, with 0.31% false positives over 2 million absent ids; proposer B, with another probe scheme, measured 0.195%. One run each.
- **Cited from the proposals.** Proposer B's prototype tables (heap after a forced collection, tables filled with random bytes), read costs and append time, on the same machine model with Go 1.26.0, one run each. Proposer A's estimates of its own layout (100 to 108 MiB with its overlay full, at 200,000 nodes in all) are arithmetic, checked here line by line; they count neither folders nor deleted nodes beyond that.
- **Not reached.** `docs/scenarios.md`; the main design and the specification beyond the searches named; the code of `internal/store`, `internal/seal` (beyond the overhead) and `internal/engine`.
- **Counters.** Register: a design draft, with estimates. Borrowed lines: the field tables follow proposer B, as attributed above; quotations of the M2 design and the delta check are verbatim. Drift: the departures listed in section 10. Touched: this file only, in the repository; one scratch program outside it. Persona: none.

## 12. Review record

**Date worked on:** 2026-12-09, from the session environment. **Register:** a review record (findings by reading, the agents'), with the dated notes that apply it. **Reviewed:** this file, draft 1, untracked on branch `m2-tree-commit` above commit `5d6093f`; before these notes its SHA-256 was `dade91963fb8f3ceb74ed6db9d2c72f18b3f572ae92256df7ef5e88a0350ab67`. Nothing was run against code: no code of slice 2 exists.

**Process.** The short review that condition M2R-11 asks for before slice 2's code:

1. two independent layout proposals, A and B;
2. a judge that chose between them and drafted this file (section 11 says what it took from each);
3. two review lenses, correctness and cost, each filing findings against the draft;
4. a skeptic that tried to refute every finding and set the severity of each one it confirmed;
5. an agent that applied the result for the main Claude session: a dated note beside the text each MAJOR or MINOR condition corrects (there was no BLOCKER), and this record. NOTE-level findings get no note.

The proposals, the findings and the verdicts were handed over as structured text; none of them is in the repository.

**Counts.** Severities are the skeptic's unless marked "filed".

- Filed: 32 findings (MAJOR 7, MINOR 19, NOTE 6): correctness 15, cost 17.
- Confirmed: 32 (MAJOR 4, MINOR 20, NOTE 8). Refuted in full: none; in part: 3 (below). The skeptic lowered three findings from MAJOR to MINOR and two from MINOR to NOTE, raised none, and found no BLOCKER.
- Conditions: 24. LR-1 to LR-4 are MAJOR and LR-5 to LR-24 MINOR; within a severity they follow the order of the skeptic's verdicts.
- Notes written: 40, of which 39 apply conditions (some conditions in more than one place) and one sits beside the status line.

| Condition | Finding | Severity | Where applied |
|---|---|---|---|
| LR-1 | correctness/removal-ignores-discards: removal handles versions only, so a removed segment's discards keep applying | MAJOR | 6, after the steps; 2.2, small tables |
| LR-2 | correctness/stepwise-merge-splits-segments: published steps of 16 records split segments and units, and `Close` can then hide records across restarts | MAJOR | 5, A large arrival in a session; 7, Written; 10, L-12 |
| LR-3 | correctness/kept-placement-from-last-heads: a deleted folder's kept placement depends on which delete arrived last | MAJOR | 3.1, The fast path; 2.2, small tables; 10, L-7 |
| LR-4 | cost/spill-peak-unbudgeted: a routine spill peaks at about 103 to 114 MiB | MAJOR | 5, Peak; 2.2, node row; 8, Run |
| LR-5 | correctness/shared-chunk-range-freed: a shared chunk range can be freed while a head still uses it | MINOR | 2.2, chunk row |
| LR-6 | correctness/refused-replacement-crosses-nodes: step 2's replacement crosses nodes, and removal does not follow it | MINOR | 3.1, second paragraph; 10, L-4 |
| LR-7 | correctness/fast-path-move-meets-delete: a waiting move whose base turns out to be a delete stays a head | MINOR | 3.1, The fast path |
| LR-8 | correctness/bloom-hash-unspecified: the saved filter's probes are not stated, and a per-process seed would break it | MINOR | 2.2, Bloom filter |
| LR-9 | correctness/block-reads-unchecked: block reads check for damage only, so a wrong reference can loop or mix nodes | MINOR | 2.4, A block; 7, Decode |
| LR-10 | correctness/rebuild-without-vanished-segment: what a rebuild does with a seen segment that left the folder is undefined | MINOR | 7, A rebuild |
| LR-11 | correctness/id-tables-not-node-scoped: index hits and pending entries do not match the node | MINOR | 3.1, second paragraph; 2.2, small tables |
| LR-12 | correctness/segment-row-number-overflow: no rule for a full table of tags, labels or key ids | MINOR | 2.2, segment row |
| LR-13 | cost/session-rebuild-doubles-tree: a rebuild in a session runs beside the published snapshot, about 156 to 161 MiB | MINOR (filed MAJOR) | 5, Peak; 1, In one line |
| LR-14 | cost/per-segment-growth-omitted: segment and seen rows grow too, about 138 bytes per merged segment | MINOR (filed MAJOR) | 2.3, margin |
| LR-15 | cost/peak-check-cannot-see-transients: samples taken between calls miss the transients | MINOR (filed MAJOR) | 8, Peak |
| LR-16 | cost/seen-row-and-engine-items-labelled-measured: the "measured" column holds figures nobody measured, and the 88-byte seen row is not specified | MINOR | 2.3, after the table |
| LR-17 | cost/slow-path-cost-understated: the slow path's derivation and working memory are not counted | MINOR | 3.2, Cost; 9, The autosaved file |
| LR-18 | cost/engine-listing-transient-uncounted: the full listing adds about 17 to 18 MiB to a refresh | MINOR | 5, Open with the cache |
| LR-19 | cost/tombstones-unbounded: up to about 300,000 tombstones, about 20 MiB, are not a small table | MINOR | 2.2, small tables |
| LR-20 | cost/unbounded-query-results: `History` returns every version at once | MINOR | 3.3, after the tree package's API |
| LR-21 | cost/share-without-margin: the 98 MiB limit has no margin, and the quantity measured is not settled | MINOR | 1, What the budget counts; 8, Slice 4 |
| LR-22 | cost/held-snapshot-arrival: a held snapshot keeps about 46 to 54 MiB, and M3's rule misses one refresh of many steps | MINOR | 5, A large arrival in a session; 9, Held snapshots; 10, L-12 |
| LR-23 | cost/benchmark-steady-state-understates: the run measures a more compact state, with no baseline | MINOR | 8, Fail |
| LR-24 | cost/benchmark-workload-inconsistent: the generator's figures contradict each other | MINOR | 8, Data |

**Refuted.** No finding was refuted in full. The skeptic refuted part of three:

- correctness/decode-store-binding (now NOTE, filed MINOR): that the calls at Open cannot be ordered. `Decode` reads no block, so the engine can read `StoreGen` and `StoreLen` from the key it returns, open the log, and bind it afterwards.
- correctness/stat-collides-rendered-names (NOTE): that a stored name folding like a suffixed one stops `Stat`'s search. Step 9 lengthens a suffix until it collides with no shown name, so the suffixed name's own group is empty, except at the 32-hex cap with names made to collide.
- correctness/id-tables-not-node-scoped (LR-11): the sequence with a single naming record. 3.1 says every lookup by version id comes with its node, and a pending entry carries one; the gaps of index hits and of one node per entry stand.

**NOTE-level findings, without notes,** for slice 2 to settle when it writes the text they touch:

- correctness/decode-store-binding (filed MINOR): the API makes the engine bind the store after `Decode` returns the key; `Store` gains `Gen()` and `Len()` for a cheap check; `Encode` takes `StoreGen` and `StoreLen` from the snapshot's own store, not from the caller; and segment rows keep their numbers for the life of a generation, since each stored row's `Home` names one by number.
- correctness/stat-collides-rendered-names: `Stat` handles `Recovered` (and its lengthened forms) by name in the root, and matches a rendered name exactly within its collision group before stripping a suffix; `Collides` checks stored names, suffixed rendered names and `Recovered`, not only the collision keys of stored names; 3.5's query comparison adds these cases.
- correctness/tombstone-clearing-and-scan-scope: any arrival of a tombstoned id, such as the first copy of a re-sealed commit (design 4.9), clears its tombstone; and since `Scan` reads blocks that other snapshots appended, removal acts only on rows the merged snapshot's own chains reach, or `Merge` and `Spill` apply only to the newest snapshot of a store, checked in code.
- correctness/tree-io-contract-2-1: the tree now reads and appends through its `Store` (reads in `Merge` and the version queries, appends in `Spill` and `Builder.Add`), so those calls can fail, and a snapshot's store reads fail after `Close`. Dated notes are proposed beside design 2.1 and beside 3.2's `Merge` comment, `internal/tree/doc.go` changes in slice 2, and L-13 reads "keeps those imports out", not "tested".
- cost/fallback-index-margin (filed MINOR): an index of every version that snapshots can update is paged copy on write, about 17.4 bytes per entry at about 69% fill [recall], 19.9 MiB at 1.2 million, which puts M2 at about 99 to 102 MiB; a sorted array instead needs a 13.7 MiB rebuild at each spill. This strengthens L-2.
- cost/cache-and-file-size-figures: section 7's terms add to 57.8 to 66.2 MB at D = 50,000, not 64 to 68, and L-11's 64 to 71 MB is about 64 to 69; section 1's "120 to 225 MB" for the remedy's file has neither a label nor arithmetic (about 156 to 192 MB at 1.2 million versions and 86 to 102 MB at 0.5 million by this layout's sizes [judgement]).
- cost/cut-list-savings: cut 1 saves about 7.0 MB, not 9, unless the chunk-id index goes too; cut 3 removes `hist`, the only pointer to a deleted node's chain, so an undelete or `Heads(n)` would need an on-disk directory whose cost is not stated; cut 4 leaves out each spill's page copies (LR-4).
- cost/hash-index-sizing: under the index design 2.2 states (256 power-of-two pages, at most three quarters full), entries cost about 6.6 to 10.5 bytes, not "about 8"; items 6 and 10 imply index pages that no power-of-two size gives, about 0.36 MiB less in all.

**Verdict: GO_WITH_CONDITIONS** for slice 2's code on this layout.

No BLOCKER, and no finding refutes the layout's core: only the live tree in memory, every row in an append-only store with one chain per node, version queries that take the node, and a Bloom filter in place of an index of every version. At the design's one-year target the steady-state estimate of about 81 to 86 MiB stands. As drafted, though, the incremental merge would not equal the fresh merge in three cases: a removed segment's discards keep applying, so a thief's change stays shown (LR-1); a deleted folder's kept placement depends on which delete arrived last (LR-3); and published steps of 16 records split segments, which can show a conflict copy nobody made and, after `Close`, hide records across restarts (LR-2). And a routine spill would pass M2's 98 MiB share (LR-4). Each has a stated fix that is cheapest before code: LR-1, LR-3 and LR-4 change slice 2's tables and merge, and LR-2 changes what the cache key means and how slice 4 steps. The twenty MINOR conditions close gaps for junk and cross-node input (LR-5 to LR-12) and correct the budget's arithmetic and its measurement (LR-13 to LR-24). With them, several rare or passing moments (a rebuild in a session, the full listing, a held snapshot, many tombstones) reach or pass the share, so the stated margin of 12 to 17 MiB is thinner than it reads, and slice 2's benchmark must catch transients, not only the steady state. Code may start once the main session accepts these notes.

**Left to decide.**

- The owner: which quantity the 150 MiB counts, live heap or the process's memory after `FreeOSMemory` (LR-21), needed before slice 2's exit, not before its code; and, only if LR-13's recommended option is not taken, whether about 156 to 161 MiB during a rebuild in a session is accepted.
- The main session: accepting these notes; proposing the dated notes beside design 3.3 step 2 and proposed F-200 (LR-6) and beside design 2.1 and 3.2's `Merge` comment (the NOTE on I/O), with those section 10 already lists; before slice 4, whether cut 2 of section 8 is the plan (LR-14); and section 8's slice-4 question, now with a margin (LR-21).

**What was not checked.**

- Nothing was run against code, since no code of slice 2 exists. Every failure sequence was reasoned from the texts by the lens that filed it and checked on the texts by the skeptic; none was reproduced.
- The measurements the notes cite come from the cost lens's and the skeptic's scratch programs outside the repository (Go 1.26.0, macOS on arm64). The agent that applied the review did not re-run them, and the skeptic did not reproduce the cost lens's slow-path decode figures. That agent re-did the arithmetic the notes quote with a short calculation, and each figure agreed to the precision given; it read the `runtime/metrics` names in `go doc runtime/metrics` (Go 1.26.0).
- It read this file in full; the M2 design's 2.1, 3.1 to 3.7, 4.2, 4.6, 5.1 to 5.7, 6.1 to 6.4, 7.5, 7.7, 8.4, 9.1 to 9.6, 11.4 to 11.6 and 12, with their dated notes; the delta check's header, counts, verdict, conditions, refuted and rescue tables and what it did not check; `CONTRIBUTING.md` on correcting design documents; `Record` in `internal/format/record.go`, `Item` in `internal/store/store.go`, the signature of `Folder.List` and `internal/tree/doc.go`. F-012 in the specification and the D1 notes of the main design were read by search only. Not read: `docs/scenarios.md`, the two proposals, and the lenses' working notes.
- It did not re-derive the findings or the skeptic's verdicts, and no second skeptic pass read the notes, so whether each correction is enough is not checked. One consequence found while applying LR-2 is stated in its note as a residual [judgement].
- Whether the lenses read exactly the bytes hashed above.
- Every [recall] fact and [judgement] estimate in the notes, the memory figures above all; Windows; cold caches; slower machines.

**Counters.** Register: a review record and dated notes; the findings and verdicts are the agents'. Borrowed lines: the notes follow the findings' and the skeptic's wording, shortened and put in plain words; quotations of this layout and of the design are verbatim. Drift: where a finding offered options, its note states the finding's recommended one and names the others (LR-5, LR-13, LR-19); one residual was added (LR-2). Touched: this file only, by added notes and this section. Persona: none.
