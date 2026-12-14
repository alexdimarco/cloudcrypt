# M1 adversarial pass

This file records the adversarial pass of milestone M1, the design's first milestone ("Foundations and format kit"). An adversarial pass is a review in which a reviewer tries to break the code (`CONTRIBUTING.md`, "Review gates"). Design section 12 makes "an adversarial pass (key handling, parsers)" a review gate of M1, and M1's exit says the pass "is filed". This file files it.

## Part 1: the M1 codecs

- **Date:** 2026-12-08. The parsers and durability reports and the fixer's report give this date; the key-handling report gives none.
- **Who:** agents working for the main Claude session. Six builder agents wrote the code (seal; wire; the chunker; the store; the key file; packs, segments and records). Three reviewer agents then tried to break it, one per area: key handling; parsers; durability and Windows. A fixer agent, the "M1 fix-up agent" of the specification's change log, applied their findings. An agent for the main Claude session wrote this record from their reports. The owner has not reviewed it.
- **What was reviewed:** the M1 codecs, built against draft 2 of `docs/format-spec.md`. A codec is the code that writes (encodes) and reads (decodes) one kind of vault file.
- **Where the fixes are:** the commit "M1 format kit: seal source, wire reader, key file, packs, segments, records, PutNew" [repo]. The same commit brings the specification to draft 3.
- **Beyond the gate:** the gate names key handling and parsers. The third area, durability and Windows, goes beyond it. M2 has its own gate for data loss (design section 12).

### In short

- The reviewers made 34 findings: 2 blockers, 9 major, 12 minor and 11 nits (counted from their reports).
- Both blockers and 8 of the 9 majors are fixed. The ninth major, D5, was not applied: it is open as decision 24 of the specification.
- All 23 minor findings and nits were applied, two of them only in part: PR-8 (some values at a cap still have no test) and D11 (the code changed, but its premise is unconfirmed).
- Each fix that changes behaviour has a test that was seen to fail (red first, or red by mutation) and passes now, except where the tables say otherwise.
- The reviewers also listed problems in the specification's text. Draft 3 changed the text for all of them but three: one needed no change (F-072), one was left to M2 (F-133), and one became open decision 24 (F-017 on Windows).
- Three questions stay open: Windows cloud placeholders (decision 24), whether a Windows rename survives a power cut, and whether long Windows paths need a prefix. See "Open items".

### Words used here

- **Finding:** one problem a reviewer reported, in the code or in its tests. Its id names the area: KH for key handling, PR for parsers, D for durability and Windows. The D ids belong to this pass; they are not the delta-check conditions D1 to D12 that the design cites.
- **Severity:** the reviewer's own grade, from most to least serious: blocker, major, minor, nit. The reports define only blocker, in one line: "a test that cannot catch the bug it exists for" (PR-1).
- **F-number:** a numbered rule of the format specification, `docs/format-spec.md`. "Draft 3" and "section 13" refer to that document.
- **Mutation:** a small deliberate change to the code, such as deleting a check or changing a limit, made to see whether a test notices. A mutation that leaves every test passing has "survived": no test guards that code.
- **Probe:** a short test a reviewer wrote in its own copy of the code to show a defect. Probes are not in the repository.
- **Fuzzing:** running a decoder on many generated inputs, looking for a crash, a hang or too much memory.
- **Red first:** the new test failed on the code as built, and passes after the fix.
- **Red by mutation:** the test was seen to fail while the code it guards was broken on purpose for a moment, and the code was then restored. `CONTRIBUTING.md` ("Every fix is proven red, then green") allows this where the guarded code already exists. Most such findings were tests missing for code that was already right.
- **Green now:** the test passes. The fixer saw the whole suite pass after the fixes, and so did the check under "How this record was checked". Windows-only tests passed on the Windows 11 test machine, in the fixer's run only.
- **Vault files:** a **key file** holds the vault key, sealed once under the password (the password slot) and once under the recovery key (the recovery slot). Its **cutoff** block records keys retired by a key replacement. Its **keycheck** block checks that the key is right and, under F-072, covers every earlier byte of the file. A **pack** holds encrypted chunks of file content, each sealed as one **frame**. A **segment** holds one commit's **records**; a record describes one change, such as a new version of a file. A small chunk can be stored **inline**, inside the segment instead of a pack. **Associated data** is data a seal authenticates without encrypting it.
- **Store terms:** `PutNew` is the store's create-only write: it publishes a file under a name only if no file has that name yet. To **flush** is to ask the operating system to put written data on disk now. A **shard folder** is a folder directly inside `packs/` or `log/` (F-017). A **seam** is a function held in a variable so that a test can replace it. **Dedup** means storing equal content once.

### Scope

Each reviewer's area, as its report shows it:

| Area | Packages | Specification |
|---|---|---|
| Key handling | `internal/seal`; the key file and the recovery key in `internal/format` | Sections 3 (keys, labels and associated data), 4 (the key file) and 8 (the recovery key's displayed form); seal's random source (F-151) |
| Parsers | `internal/wire`; packs, segments, records and object names in `internal/format` | Sections 1 (conventions, bounds and refusal, file names), 2 (the common header), 5 (packs), 6 (segments) and 7 (records) |
| Durability and Windows | `internal/store` (`PutNew` and the folder store), `internal/platform` (the atomic write and Windows renames), `internal/engine` (the chunker) | Section 10 (create-only writes and chunk sizes); the folder rules F-016, F-017, F-019 and F-022; F-092 (the largest chunk) |

The test vectors, the independent decoder and `doctor` were not in this pass (see Part 2).

### Method

- **Copies.** Each reviewer worked in its own copy of the Go module and did not write to the repository. After every batch of mutations, the key-handling reviewer checked that its copied packages were byte for byte as before. The parsers reviewer confirmed that its copy matched the repository for every file it reviewed.
- **Mutations.** The key-handling reviewer aimed mutations at the key file's bindings, caps and checks, and spot-checked builders' "Break it by" lines (the line in each test's comment that says how to make it fail). The parsers reviewer tried every "Break it by" line in `wire` (34 mutations) and in the pack, segment, record and object-name tests of `format` (29 mutations); every one turned a test red. It then mutated checks that no such line names. The durability reviewer mutated the store's flushes, comparisons and error mapping, and the chunker's constants and hash step. Each surviving mutation became a finding or got a stated reason (see "What was not checked").
- **Probes.** Each probe showed a defect on the code as built, or showed that a mutation the existing tests missed could be caught.
- **Fuzzing.** See "Fuzzing" below.
- **Independent computations.** The key-handling reviewer wrote its own Python program for the recovery key's displayed form (section 8 of the specification). The fixer wrote its own in Python and in Ruby. The fixer produced the chunker's expected values by running the predecessor's own `chunker.go`, after checking its SHA-256.
- **The Windows 11 test machine.** The Windows code ran on a Windows 11 test machine. The store builder ran the first tests there. The durability reviewer read the log of that run and did not connect itself. The fixer ran the final `platform` and `store` tests there. The reports show no run on CI's hosted Windows runner.
- **The fixer** worked in the repository. Where a finding called for a test, it saw the new or changed test fail, either on the code as built (red first) or with the guarded code broken on purpose (red by mutation), and then pass; the tables note the exceptions. Its other checks are under "Checks after the fixes".

### Findings: key handling

| Id | Severity | What was wrong | What happened |
|---|---|---|---|
| KH-1 | blocker | F-072 makes the `keycheck` block cover every earlier byte of a key file, so that nobody can remove a `cutoff` block from a copy. No test guarded this: with the cutoff blocks left out of the check, every test still passed. The code itself was right. | Fixed. New `TestKeyFileCutoffRemovalRefused`: a copy of a file with two cutoff blocks, one removed, still parses, but no credential opens it. Red by mutation (`block 3 removed: the vault key gives <nil>`); green now. |
| KH-2 | major | When the encoder copied the recovery slot from an older file, it checked only the vault id and key id. It did not check that the new password slot wraps the same vault key, so it could write a file the recovery key no longer opens, with no error (F-063, F-177). | Fixed: the encoder refuses that case. New case "copied recovery slot wraps another vault key" in `TestEncodeKeyFileRefuses`. Red first (613 bytes written, no error); green now. |
| KH-3 | major | When the encoder copied a `cutoff` block, it checked fields the caller can edit, not the stored block itself. It could write a key file that every reader refuses as malformed (F-080, F-177), so a key replacement could write a key file no device can open. | Fixed: the encoder opens each copied block again under the new file's key for that block and the new vault id, checks what it reads, and sizes the block from its stored bytes. Two new cases in `TestEncodeKeyFileRefuses`: "copied cutoff under a wrong history key" and "copied cutoff with edited fields". Red first (665 and 613 bytes written); green now. |
| KH-4 | major | No test sealed a `cutoff` block independently and checked that it opens. So the block's key label, its associated-data label and its binding to the vault id were not pinned: a change made the same way in reader and encoder went unnoticed. | Fixed. New `TestKeyFileHandSealedCutoffOpens`: a block sealed by the test's own helper opens and reads back. Red by mutation (the vault id left out of the associated data; the history purpose used instead of the cutoff purpose); green now. |
| KH-5 | major | No test pinned the bit order of the recovery key (F-138) or of its fingerprint (F-139): the known-form test used values that read the same either way. A mistake shared by encoder and decoder would ship, and a recovery key is kept on paper for years. | Fixed. `TestRecoveryKeyKnownForm` gains a known pair: key bytes 00 to 1f with a vault id starting 12 34 56, read back as the same key and the fingerprint 0x12345. The reviewer's Python program, the fixer's Python and Ruby programs and the Go code all give the same form. Red by mutation (fingerprint characters least significant first); green now. |
| KH-6 | minor | No test checked the counts at their caps: 1,024 history entries (F-064), 1,024 retired ids and 16,384 runs (F-068). Raising any of these caps by one went unnoticed. | Fixed. New `TestKeyFileCountCaps`: each count is accepted at its cap, and one more is refused by the decoders and the encoder. The caps are written as literals. Red by each of the three cap-plus-one mutations; green now. |
| KH-7 | minor | A block length above 4 MiB was refused as "too large", but a smaller length past the end of the file as "malformed". F-056 says both are malformed, so one kind of input got two classes. | Fixed: any block length past the end is now malformed. New case "body length 2^32-1" in `TestParseKeyFileRefusals`. Red first (it got "too large"); green now. |
| KH-8 | nit | Exported functions panicked on nil or empty values that a caller builds, such as an empty `KeyFile` or a nil argument. Hostile key files did not reach these paths: a 30-second fuzz run of about 7.4 million inputs found nothing. | Fixed: these calls no longer panic. New `TestKeyFileZeroValuesRefused`. Red first (panic `slice bounds out of range [:16]`); green now. |
| KH-9 | nit | The recovery-key read-back compares in constant time, but it first looked up each character with a search that is faster for some characters. So the time taken depended on the secret's characters. The risk is low: both strings are already in the process's memory. | Fixed: the lookup uses a fixed 256-entry table. Behaviour is unchanged, so there is no new test. The existing `TestRecoveryKeyTypingRules` went red when the table lost the `L` alias, and is green now. The timing itself was not tested. |

### Findings: parsers

| Id | Severity | What was wrong | What happened |
|---|---|---|---|
| PR-1 | blocker | The 1 MiB cap on a whole record (F-119) had no test that could catch its removal. The test's oversized record was one huge field, which a field cap already refuses, so the record cap could go with every test green. The runtime effect is an unenforced cap, not a memory or safety problem. | Fixed. The oversized case in `TestRecordFieldRules` is now a record whose fields are 600,000 bytes each, so only the record cap refuses it. `TestSegmentBodyRules` gains the same record. Red by mutation (the record cap raised to 16 MiB in each decoder; the cap off by one, caught by a new record of exactly 1 MiB); green now. |
| PR-2 | minor | `OpenPackFrame`, which opens one frame of a pack by its offset, did not know the frame's expected length, so it could not recognise a short read (F-163). A cut-off frame came back as a malformed chunk or as "not authentic", depending on its length. | Fixed. `OpenPackFrame` now takes the sealed length. A shorter frame is malformed with an end-of-input reason; a longer one is malformed with trailing bytes. Its comment says a short read and "not authentic" both mean "not delivered" until the pack is checked against its name. `TestOpenPackFrame`: red first (`frame of 0 of 52 bytes: chunk of plain length 0`); green now. |
| PR-3 | minor | `EncodeSegment` wrote a device label that is not valid UTF-8. F-107 says writers write valid UTF-8, and F-177 says an encoder refuses what a reader would. | Fixed: the encoder refuses such a label, and a nil segment. Case "label that is not UTF-8" in `TestEncodeSegmentRefuses` [repo]. Red by mutation; green now. |
| PR-4 | minor | `EncodeSegment` wrote an inline chunk that no chunk-list entry in the segment names, against F-113 and F-177. Readers accept such a segment, so only the encoder can stop it. | Fixed: the encoder refuses it. Case "inline chunk no record names" in `TestEncodeSegmentRefuses`. Red first (1,093 bytes written, no error); green now. |
| PR-5 | minor | The fuzz target `FuzzReader` measured memory twice per operation, and each measurement pauses the whole program. It ran about 900 inputs per second, about 400 times slower than the other wire targets. That starved nightly fuzzing of the main reader. | Fixed: memory is measured once per input. Afterwards it ran 42,077 inputs per second in a 10-second run, and 525,769 inputs in the 20-second smoke run. No red step: this is a speed change. |
| PR-6 | nit | No test checked that a pack in the wrong folder (`log/<xx>/<id>.ccp`) or with no extension (`packs/<xx>/<id>`) counts as misnamed (F-018, F-019). The code was right. | Fixed. Both names added to `TestIdentifyRenamedAndMisnamed` [repo]. Red by mutation; green now. |
| PR-7 | nit | No test covered `ParsePack`'s check that the footer is at least the smallest sealed footer. Without the check, a pack with an empty or 1-byte footer would be refused as "not authentic" instead of "malformed". | Fixed. `TestPackCapsBeforeAllocation` [repo] now expects a footer one byte under the minimum to be refused with `errPackFooterShort`. Red by mutation; green now. |
| PR-8 | nit | Values exactly at a cap were not tested in `format`, so an off-by-one change that refuses a legal value stayed green. Nine such mutations survived. | Fixed in part. The fixer added at-cap cases for 256 base ids, an inline chunk of 1 MiB (in a record and in a segment), a pack chunk of 16 MiB, and a record of exactly 1 MiB, in `TestRecordFieldRules` and `TestSegmentBodyRules` [repo]; each was red by mutation and is green now. The reviewer also named a pack of exactly 32 MiB from `PackBuilder`, a segment body of exactly 16 MiB, files exactly at their cap in `ParsePack`, `ParseSegment` and `identifyObject`, and an `OpenPackFrame` frame of exactly 16 MiB + 40. Neither the fixer's report nor a search of the format tests shows cases for these [repo]. |
| PR-9 | nit | The memory bounds in `FuzzRecord`, `FuzzChunkList` and `FuzzSegmentBody` allowed 64 times the input size, loose enough to hide a large rise in memory use (F-160). The reviewer measured 7.9 times. | Fixed. The bound is now 16 times the input plus 1 MiB. All three targets fuzzed for 20 seconds with no failure. No red step is reported. |
| PR-10 | nit | `ReadCapped` looped forever on a reader that keeps returning no bytes and no error. Go allows such a reader but discourages it, and the wire builder hit the same loop during a mutation. | Fixed. After 100 empty reads in a row it returns an error that wraps `io.ErrNoProgress`. New `TestReadCappedNoProgress`. Red first; green now. |

### Findings: durability and Windows

| Id | Severity | What was wrong | What happened |
|---|---|---|---|
| D1 | major | No test guarded the flush of the temporary file before its rename (F-155). Deleting that flush left every store test green, so a power cut could leave an empty or partial file under its final name after `PutNew` reported success. | Fixed. A new seam for the file flush, and new `TestPutNewFlushesFileBeforeRename`: the flush must come before the rename, and a flush error fails the write with nothing published and no temporary file left. Red first, against a stub (`events [rename], want [sync rename]`); green now. |
| D2 | major | `PutNew` flushed a new shard folder's parent only when its own call created the folder. If that flush failed, or another writer created the folder and had not flushed yet, a later `PutNew` skipped the flush and reported success. A power cut could then lose a file reported as written. | Fixed. The folder store remembers which folders it has flushed into their parent, and flushes the parent of any folder on the path it has not. New `TestPutNewRetriesFolderFlush`. Red first, against a stub (the retry did not flush `packs/`); green now. |
| D3 | major | The test meant to catch `PutNew` taking a different file as "the same bytes" used only files smaller than the 64 KiB block it compares at a time. A comparison of the first block alone passed it. Two files that differ after 64 KiB, such as a damaged pack (F-156), would then count as a successful retry. | Fixed. `TestPutNewDifferentBytesNameTaken` gains two 200 KiB files that differ only in the last byte. Red by mutation (only the first 64 KiB block compared); green now. |
| D4 | major | The test case for a chunk size above 16 MiB built its input from the very constant under test. Raising the cap back to the predecessor's 128 MiB still passed, and the chunker could then make chunks that every reader refuses (F-092). | Fixed. The chunker now uses `format.MaxChunkSize`, the readers' own constant, and `TestChunkParamsValidate` uses the literal 16 MiB. Red by mutation (cap raised to 8 × 16 MiB); green now. |
| D5 | major | [recall for the OneDrive fact] Go 1.23 and later report a Windows file that carries a reparse point (a tag that tells Windows to handle the file specially) as irregular, unless the tag marks a symbolic link, an AF_UNIX socket or a deduplicated file. OneDrive's on-demand files carry cloud-files tags [recall]. If so, the store would skip those files or refuse to open them: a OneDrive vault on Windows would read as empty, and a `PutNew` retry would answer "name taken" for its own file. | Not applied. The Go half is confirmed [repo: Go 1.26's `os/types_windows.go`]. Whether OneDrive's files reach CloudCrypt with those tags is [recall, unchecked], and no test here can make such a file. The reviewer's own fix says to check a real OneDrive folder first. Recorded as decision 24 (open) in section 12 of the specification, with the candidate rule. See open item 1. |
| D6 | minor | No test checked which errors from the create-only rename select the hard-link fallback on Linux and macOS, or the refusal on Windows. Every fallback test injected its error below that mapping. Breaking the mapping would make `PutNew` fail with a raw error on exFAT, SMB or old kernels, instead of falling back or giving F-157's message. | Fixed. The mapping is now a separate function per system. New `TestClassifyRenameErr` (Linux and macOS): red first, against a stub (`invalid argument ... want errNoExclusiveRename`); green now. New `TestClassifyRenameErrWindows` passed on the Windows 11 test machine; no red step is reported for it. |
| D7 | minor | When the final name already holds the same bytes (a retry after a crash, F-156), `PutNew` flushes the folder before it succeeds. No test covered that flush: removing it left every test green. | Fixed. `TestPutNewFlushesFolders` now checks that this retry flushes the shard folder once. Red by mutation; green now. |
| D8 | minor | F-183 says an error from the parent-folder flush fails the write, but no test checked that the error is returned. Ignoring it passed every test. | Fixed. `TestPutNewRetriesFolderFlush` checks that the error is returned and nothing is published. Red by mutation; green now. |
| D9 | minor | Nothing pinned the chunker's gear table (the fixed random numbers its rolling hash uses) or its hash step. A change would go unnoticed, and devices on different builds would then cut the same content differently and lose dedup between devices (F-158). The port itself matched its source, apart from the changes the builder reported. | Fixed. New `TestChunkerGolden` pins gear-table entries 0, 1 and 255 and the SHA-256 of the 19 chunk lengths of a 24 MiB test input, with values from the predecessor's own `chunker.go`. Red by the reviewer's three mutations (the table's seed plus one; a different shift; a cut test on the high bits instead of the low ones); green now. |
| D10 | minor | On Windows, the atomic file write still renamed with `os.Rename`, without `MOVEFILE_WRITE_THROUGH` (a flag asking Windows to finish the move on disk before it returns). So design 6.1's first principle still had a gap there. The write-through rename existed, but only tests called it. | Fixed: the atomic write now renames through it. New Windows test `TestRenameWithRetryWritesThrough` passed on the Windows 11 test machine and failed in a build with the change undone. Whether the flag makes a rename durable is still [recall]; see open item 2. |
| D11 | minor | [recall, unchecked] The Windows rename passed plain paths, without the `\\?\` long-path prefix that `os.Rename` adds. On a machine without long paths turned on, a vault path near 260 characters could make `PutNew` fail where `os.Rename` would succeed. | Fixed in part: the code changed, but its premise is unconfirmed. Absolute paths of 248 characters or more now get the `\\?\` (or `\\?\UNC\`) prefix. `TestLongPath`, a test of the prefixing alone, passed on the Windows 11 test machine and failed in a build with the change undone. The planned integration test `TestRenameNoReplaceLongPath` was removed: on that machine a rename without the prefix worked in a folder of about 375 characters, so its "Break it by" line would have been false. See open item 3. |
| D12 | nit | No test checked that a real hard-link failure, such as a disk error, comes back as itself and not as "this folder cannot make create-only writes", which F-157 treats as a lasting refusal. | Fixed. `TestPutNewRefusesWithoutCreateOnly` now requires a disk error (EIO) from the link to come back as EIO. Red by mutation; green now. |
| D13 | nit | `TestRenameExclusiveNeverReplaces` had no build constraint, so it would fail on a Unix other than Linux or macOS, such as FreeBSD, where the store has no exclusive rename. The reviewer read this from the code only. | Fixed. The test moved to `internal/store/rename_test.go`, with `//go:build linux \|\| darwin \|\| windows`. No red step: no BSD system was used. It passed on the Windows 11 test machine. |
| D14 | nit | `Store.List` promised results sorted by name but joined the listings of each folder, so a name with a character below `/` could come out of order. Real shard names are hex, so nothing broke. | Fixed. `List` sorts the whole result. New `TestListSortedByName`. Red by mutation; green now. |
| D15 | nit | Two rules were written twice: the store copied the platform package's list of "cannot flush a folder" errors, and the chunker copied the largest chunk size from `format`. Each pair could drift apart. | Fixed. The platform package now exports `FlushUnsupported`, and the store uses it; the chunker uses `format.MaxChunkSize` (see D4). No test is reported for the first part. |

### Specification issues and draft 3

Each reviewer also listed places where the specification was unclear or wrong. The fixer recorded each change it made as one line of the draft 3 entry in section 13's change log. The middle column below quotes those lines.

#### Key-handling reviewer

| Issue raised | Draft 3 change-log line | Notes |
|---|---|---|
| F-056 gave one kind of input two classes (KH-7). | F-056: a body length past the end is malformed however large it is. | Code: KH-7. |
| F-170 left open whether a writer may trust a reading of a block that it already holds (KH-3). | F-170: a copied `cutoff` block is opened again under the new file's keys and vault id before it is checked. | Code: KH-3. |
| F-062 and F-063 did not say that a writer that copies the recovery slot must wrap the same vault key (KH-2). | F-062: a writer that copies the recovery slot checks that it wraps the same vault key. | Code: KH-2. |
| F-077 [judgement]: anyone who can write to `keys/` can plant up to 8 files with higher `fileGen` numbers and costly but allowed Argon2id numbers (up to 1 GiB and 10 passes, in 4 distinct sets). Each password attempt then costs up to 8 costly derivations, and the real file is never tried. The recovery key still works. | F-077: states the residual of planted costly key files [judgement]. | The reviewer's other option, trying first the files whose `fileGen` is at most the device's recorded one plus 1, is named in F-077 but not required [repo]. |
| Endorsed two builder points: Luhn mod 32 misses a swap of adjacent `0` and `Z` (F-140, F-141), and a key followed by a line ending is refused (F-143; a probe confirmed it). | F-140: states the residual that a swap of `0` and `Z` goes uncaught. F-143: a line ending refuses the input; a caller strips it first. | The reader itself was not changed; see "Not applied". |
| F-072 is right, but its purpose was untested (KH-1), so decision 1 of section 12 should not be marked verified until a test exists. | None. | No change needed. The test now exists (`TestKeyFileCutoffRemovalRefused`). Section 12 still lists decision 1, like every decision there, as open until accepted [repo]. |

#### Parsers reviewer

| Issue raised | Draft 3 change-log line | Notes |
|---|---|---|
| F-127 and F-172 (also F-089) say "anything else is malformed", but F-006 and F-008 make a value above its cap "too large", and the code follows the cap rule. | F-008: a length or count above a cap is too large even where a rule says "anything else is malformed"; running out of bytes is malformed with an end-of-input reason, which a reader may class as not delivered. | |
| F-160 was too vague to test. The reviewer measured a 1 MiB record allocating 7.9 times its size, and proposed a fixed multiple [judgement: 16]. | F-160: made testable: at most 16 times the capped size [judgement], with the M1 measurement. | Test bounds: PR-9. |
| F-113 was written as a fact, not as a duty of writers (PR-4). | F-113: made a writer obligation that encoders check. | Code: PR-4. |
| F-163 did not say how a reader recognises a short read of a frame (PR-2). | F-163: defines a short read of a frame. | Code: PR-2. |
| Agreed with the objects builder, with probes: forbid an all-zero device tag in a segment's seen list (its list of the other devices' newest segments the writer had merged) (F-108); cap inline chunk-list entries 0x02 and 0x03 at 1 MiB (F-127); make sequence 0 malformed (F-103); check the record cap before "runs past the end" (F-115); fix the order of the header checks (F-161). | F-108: no all-zero tag in the seen list. F-127: inline chunk-list entries (0x02, 0x03) are capped at 1 MiB, too large above. F-103: sequence number 0 is malformed. F-115: the record cap of F-119 is checked before "runs past the end". F-161: step 3 fixes the order of the common header's checks, shared by key files, packs and segments (the key-file reader now checks `minReader` before the minor). | Code, red first: F-108 (case "zero tag in the seen list" in `TestSegmentBodyRules` and `TestEncodeSegmentRefuses` [repo]) and F-127 (case "inline chunk above 1 MiB" in `TestRecordFieldRules`). The F-161 order changed one test's expected result; see "Also for the owner". |
| Agreed with the wire builder: check the cap before the bytes that remain (F-006); say that running out of bytes is malformed with an end-of-input reason (F-008); move "field tags 0x00 and 0x80 are invalid" from F-121 to F-120; note that the 2^63 clause of F-002 and F-004 cannot fire on its own. | F-006: the cap is checked before the bytes that remain, so a length above both is too large. F-008: as above. F-120 and F-121: "field tags 0x00 and 0x80 are invalid" moved from F-121 to F-120, so it holds in every record. F-004: notes that the 2^63 clause cannot fire on its own. | F-004's note names F-002 too [repo]. |
| F-133 and field tag 0x0B: nothing says whether an all-zero target version id is valid in a `discard` record. | None. | Not applied. The fixer's reason: this is a question of merge meaning, for M2. A target that names no version is a missing referent under F-023, and the code accepts any 32 bytes, as the field table says. |

#### Durability and Windows reviewer

| Issue raised | Draft 3 change-log line | Notes |
|---|---|---|
| F-183 missed a shard folder that exists but whose entry was never flushed into its parent (D2). | F-183: covers folders that exist but were never flushed into their parent, and states the Windows gap. | Code: D2. |
| F-182 on Windows: the rule rests on `MOVEFILE_WRITE_THROUGH`, which Microsoft documents plainly only for a move done as a copy and delete [recall]. And on Windows, F-183's flush does nothing for a new folder. The reviewer proposed trying a flush of a folder handle on the hosted Windows runner. | F-182: names `platform.WriteFileAtomic`, not `platform.SyncDir`, as the one that ignores the three errors, and states the Windows write-through limit [recall]. With the F-183 line above. | F-183 now says that flushing a folder handle "is to be tried on the hosted Windows runner" [repo]. The reports do not say it was tried. See open item 2. |
| F-182 named the wrong function as the one that ignores "cannot flush a folder" errors. | The same F-182 line. | Code: D15. |
| F-156: when the existing file holds the same bytes, `PutNew` must flush the folder before it succeeds. | F-156: the equal-bytes retry flushes the final folder. | Test: D7. |
| F-017 on Windows: "regular file" is not defined for files that carry a reparse point [recall for OneDrive's tags] (D5). | Section 12: decisions 23 (chunk sizes) and 24 (Windows cloud placeholders, open). | Not made a rule. Decision 24 holds the reviewer's candidate rule until it is checked on a real OneDrive folder. See open item 1. |
| F-017 and F-019: "every shard folder" was not defined. | F-017: defines a shard folder. | |
| F-016 and F-022: nothing said what happens to a temporary file that a crash leaves. | Section 11: what happens to temporary files a crash leaves. | Section 11 says M8's garbage collection may remove a `.cc-tmp-` name more than 24 hours old [judgement]. |
| Section 10's table did not list the errors that select the hard-link fallback or mean "no hard links" (D6). | F-157 and section 10's table: the hard-link fallback is Linux and macOS only, and the table lists the errors that select the fallback or mean F-157. | Code: D6. |
| F-157 should say that Windows has no fallback. | The same line. | |
| F-158: the average chunk size must be a power of two, and devices dedup together only if they also use the same gear table and cut test (D9). | Section 10, "Chunk sizes": a power-of-two average is required, the average is defined, and M1's measurement and recommendation are recorded. | The paragraph names `TestChunkerGolden` as the test that pins the gear table and cut test [repo]. Code: D9. |

#### Not applied

From the fixer's report:

- **D5** (Windows cloud placeholders): see the durability table and open item 1.
- **D11's integration test**: see the durability table and open item 3.
- **The objects builder's proposed F-186**, at most 65,536 records per segment. The parsers reviewer measured a 16 MiB body of 8,388,446 records decoding in 0.69 s with 4,288 bytes allocated, because records are not kept. So there is no memory risk to cap [judgement].
- **The all-zero target version id** (F-133): see the parsers table.
- **Line endings in a typed recovery key** (F-143): the reader still refuses a carriage return or a line feed. Making it ignore them would loosen a check that an existing test pins, without the owner's word. The specification now says a caller strips the line ending first.
- **The wire builder's F-119 note on key-file blocks**: no change needed; the F-056 wording covers it.
- **The seal builder's open items** (a separate type for the recovery key; tests that cite no rule, such as `TestNilKeyRefused`): left for the owner; they are not review findings.

#### Other lines in draft 3

The change-log line for F-107 follows finding PR-3. The lines for F-033, F-034, F-046, F-074, F-145, F-151, section 3, section 9's seam paragraph and decision 23 do not answer an issue in the three reviewers' lists. The change log says each of its lines comes from a builder's or a reviewer's report.

### Checks after the fixes

The fixer reported these commands and results:

- **Before any change:** `go build ./...` passed. `CGO_ENABLED=0 go test -count=1 ./...` failed only in `internal/archtest`: `TestArchAllowedEdges` found four import edges missing from `internal/archtest/edges.txt` (from `internal/format` to `internal/names`, `internal/seal` and `internal/wire`, and from `internal/store` to `internal/platform`).
- **Allowed edges:** the fixer added those four edges and a fifth, from `internal/engine` to `internal/format` (for D4 and D15). All five go downward in design 5.2's order; the order and the third-party list did not change. `go test ./internal/archtest/` then passed.
- **Mutations:** 11 + 13 + 14 + 1 mutations in four batches. Every one went red for the stated reason, and each file was restored afterwards ("restored; problems: 0"). One mutation failed to build at first and was redone. The package suites passed after each batch.
- **Format:** `gofmt -l` over every Go file outside `vendor/` printed nothing.
- **Build and vet:** `go build ./...` passed. `go vet ./...` passed for darwin/arm64, linux/amd64 and windows/amd64. `GOOS=freebsd go vet ./internal/store/` passed.
- **Tests:** `CGO_ENABLED=0 go test -json -count=1 ./...` exited 0. The must-run check printed "mustrun: ok: 10 listed packages ran 473 tests, none skipped or failed".
- **Race detector:** `CGO_ENABLED=1 go test -race -count=1 ./...` passed in all 10 test packages.
- **Other systems:** test binaries for every package with tests were built for windows/amd64 and linux/amd64 (built, not run).
- **Fuzz smoke:** each of the 20 targets in `ci/fuzz-targets.txt` ran for 20 seconds. All passed, and none wrote a failing input. The counts are under "Fuzzing".
- **Windows 11 test machine:** the connection self-test passed. The SHA-256 of each test binary on the machine matched the local build. The tests ran with administrator rights. `platform`: all 22 tests passed, including `TestRenameWithRetryWritesThrough` and `TestLongPath`. A `platform` build with both fixes undone failed those two tests, while `TestRenameNoReplaceLongPath` still passed in it, so the fixer removed that test. `store`: all 17 tests passed, including `TestClassifyRenameErrWindows` and `TestRenameExclusiveNeverReplaces`. The fixer read the `LongPathsEnabled` registry setting (0) without changing it, and removed its test folder afterwards (checked: gone).
- **Recovery key:** the fixer's Python and Ruby programs both printed the form now pinned in `TestRecoveryKeyKnownForm`.
- **Chunker:** the values in `TestChunkerGolden` came from running the predecessor's own `chunker.go`.
- **Private names:** a search over `internal/`, `docs/format-spec.md` and `ci/` found none, apart from two false matches (a hex test id and an XML path).

### Fuzzing

Inputs run per target, as each report gives them. A blank cell means that run did not include the target. No run found a failure.

| Target | Package | Key-handling reviewer | Parsers reviewer, 60 s each | Fixer, 20 s each |
|---|---|---|---|---|
| `FuzzOpen` | seal | | | 14.5 million |
| `FuzzCollisionKey` | names | | | 10.8 million |
| `FuzzPortableForm` | names | | | 12.4 million |
| `FuzzForEachChunk` | engine | | | 350 thousand |
| `FuzzReader` | wire | | 53,792 | 526 thousand |
| `FuzzVarint` | wire | | 20,951,969 | 21.4 million |
| `FuzzItems` | wire | | 798,301 | 118 thousand |
| `FuzzReadCapped` | wire | | 2,150,200 | 27 thousand |
| `FuzzParseHash32` | wire | | 21,400,245 | 21.4 million |
| `FuzzParseKeyFile` | format | about 7.4 million in 30 s | | 14.1 million |
| `FuzzHistoryPlaintext` | format | | | 8.9 million |
| `FuzzCutoffPlaintext` | format | | | 6.9 million |
| `FuzzKeycheckPlaintext` | format | | | 13.0 million |
| `FuzzParseRecoveryKey` | format | passed in 15 s (no count given) | | 14.8 million |
| `FuzzPack` | format | | 317,258 | 341 thousand |
| `FuzzPackFooter` | format | | 2,526,087 | 1.26 million |
| `FuzzSegment` | format | | 511,227 | 128 thousand |
| `FuzzSegmentBody` | format | | 2,144,674 | 960 thousand |
| `FuzzRecord` | format | | 2,550,690 | 1.33 million |
| `FuzzChunkList` | format | | 1,351,977 | 1.07 million |

The parsers reviewer's runs, and the key-handling reviewer's `FuzzParseKeyFile` run, used 4 workers in parallel. The parsers reviewer's `FuzzReader` count comes from before the PR-5 fix. Counts from different runs are not comparable: the runs differ in length and in machine load [judgement]. One gap is large enough to note: `FuzzReadCapped` ran 2,150,200 inputs in the reviewer's 60 seconds but 27 thousand in the fixer's 20 seconds, and neither report explains it.

### What was not checked

- **Hosted CI.** The reports show no run on GitHub's hosted runners. The fixer's runs were on a macOS (arm64) machine and on the Windows 11 test machine.
- **Linux.** The reports show no test run on Linux. Code for Linux was compiled and vetted only, so the Linux create-only rename has not yet run (store builder). CI's Linux job will run it.
- **Windows as an ordinary user.** The Windows tests ran with administrator rights, not as an ordinary user (store builder and fixer).
- **The durability reviewer and Windows.** It did not connect to the Windows machine; it read the log of the store builder's run.
- **OneDrive.** No OneDrive folder was used (D5).
- **Power cuts.** No write was power-cut tested on any system (store builder).
- **Microsoft's documentation** on `MOVEFILE_WRITE_THROUGH` and on long paths was not read; both facts stay [recall] (fixer).
- **BSD.** No BSD system was used, and CI has no BSD job; D13 was read from the code. A FreeBSD `go vet` of the store passed.
- **Timing.** Constant-time comparison cannot be tested by mutation; the suite leaves it to review (key-handling reviewer). The KH-9 change was not timed.
- **The parsers reviewer** ran only the `wire` and `format` packages, not `go test ./...` or the full architecture tests. It ran no 32-bit tests: 32-bit code was only compiled, through `go vet`. The key-file codec was outside its area. The fixer later ran the whole suite.
- **Fuzz counts.** The parsers reviewer's counts are lower than an idle machine would give, because its mutation runs used the processor at the same time.
- **Vectors, the independent decoder and `doctor`** were outside this pass, and no test vector has been computed yet (F-148 to F-153). See Part 2.
- **Scenario rows.** No test from this pass names a row of `docs/scenarios.md`, and that file did not change.
- **Modules.** The fixer ran no `go get`, `go mod tidy` or `go mod vendor`, and did not touch `go.mod`, `go.sum` or `vendor/`.
- **Mutations that survived without a finding**, with each reviewer's reason:
  - Key handling: a zero nonce survives the format tests alone, as expected, since seal's own tests catch it. Letting `Supersedes` accept a file of another vault: negligible, since it needs the same key in two vaults. Trying another vault's key files with a recovery key: equivalent, since `UnlockRecovery` checks the vault again. Replacing the constant-time comparison with `==`: timing cannot be tested this way.
  - Parsers: the record cap off by one (caught at the wire level). A guard in `ParsePack` against a negative remaining length (redundant: a later check catches it). The encoder's label cap (redundant: the decode check catches it). A guard in `ReadCapped` against the largest integer as a cap (no realistic input reaches it).
  - Durability: removing the same-file check when the store opens a file (a narrow race between check and open, hard to test). Removing the context-aware reader, or the context check before the rename (each is redundant with the other). Not resetting the hash at a cut (equivalent while the smallest chunk is at least 64 bytes).

### Open items

1. **Windows cloud placeholders (decision 24).** Go 1.23 and later report a Windows file with most kinds of reparse point as irregular [repo: Go 1.26's `os/types_windows.go`], and F-017 considers only regular files. If OneDrive's files carry their cloud-files tags as CloudCrypt sees them [recall, unchecked], a OneDrive vault on Windows would list as empty. The candidate rule: on Windows, a file whose only reparse point is a cloud-files placeholder counts as regular, and one that cannot be read yet is "not delivered" (F-018). The fixer's smallest check: list a OneDrive folder on Windows with a Go 1.26 build and see whether its files come back irregular. The specification asks for this check on a real OneDrive folder, at the latest in M6's drill, before the rule is adopted.
2. **Windows renames and power cuts.** On Windows, `PutNew` and the atomic write rely on `MOVEFILE_WRITE_THROUGH` instead of a folder flush. Microsoft documents that flag plainly only for a move done as a copy and delete, across volumes [recall]. So whether a rename within one volume is on disk when the call returns rests on that documentation, and a new folder's entry is not known to be on disk either [recall] (F-182, F-183). No write has been power-cut tested on any system. F-183 says that flushing a folder handle is to be tried on the hosted Windows runner. The fixer's smallest next check is to run the Windows CI job on the hosted runner and read `TestRenameWithRetryWritesThrough` and `TestLongPath` in its log. That would show the flag is passed on a second machine, not that a write survives a power cut [judgement].
3. **The long-path premise.** D11 assumed that a Windows rename without the `\\?\` prefix fails near 260 characters when long paths are turned off [recall, unchecked]. On the Windows 11 test machine (build 26300, `LongPathsEnabled` = 0), a rename without the prefix worked in a folder of about 375 characters. The prefix code stays, since it matches what `os.Rename` does, and `TestLongPath` tests it. The premise that the prefix is needed is unconfirmed.

**Also for the owner:**

- **A changed expected result.** To follow F-161's order, the key-file reader now checks `minReader` (the lowest reader level allowed to read the file) before the format minor. In `TestParseKeyFileRefusals`, the case "format minor 0" now expects "malformed" (`errKFMinReader`); before, it expected "unsupported". A new case, "minReader above the build level", expects "unsupported" (`ErrNewerReader`). Both were red first. The fixer calls this a change of expected class that the specification change requires, not a loosening, and says the owner may want to see it.
- **Line endings in a typed recovery key** (F-143): the owner decides whether the reader should ignore them (see "Not applied").
- **The seal builder's open items** (see "Not applied").

### How this record was checked

- This record was written on 2026-12-08 by an agent for the main Claude session, from the three reviewers' reports and the fixer's report. Those reports are not in the repository. Every finding and every specification issue they list is in this record. The builders' own notes appear only where a reviewer or the fixer used them.
- Read for it: `CONTRIBUTING.md`, `CLAUDE.md`, design section 12 (the milestone table and M1's exit), `docs/provenance.md`, `internal/archtest/edges.txt`, `ci/fuzz-targets.txt`, `ci/must-run.txt`, the fix commit's message, and the parts of `docs/format-spec.md` this record cites, including all of sections 11 to 13.
- Checked in the repository [repo]: every test this record names exists, except `TestRenameNoReplaceLongPath`, which was removed. The cases this record places in named tests for PR-3, PR-6, PR-7, PR-8, F-108 and F-127 are there. The change-log lines quoted above are copied from section 13.
- Run for this record, on macOS (arm64) with Go 1.26, at the newest commit at the time, which follows the fix commit and changes only `docs/provenance.md`: `CGO_ENABLED=0 go test -json -count=1 ./...` exited 0, and the must-run check printed "mustrun: ok: 10 listed packages ran 473 tests, none skipped or failed". Every test this record names that is not Windows-only passed in that run. The Windows-only tests did not run there.
- Not repeated: the mutations, the probes, the fuzzing and the Windows run. Their results are as the reports give them.
- Seen while checking, and not changed here: the opening paragraph of `docs/format-spec.md` still says "Draft 2", though section 13 records draft 3 [repo]. The fix commit's message says the reviews "found two blockers and nine majors; all are fixed with tests that were red first", and its next sentence lists the Windows cloud placeholders as open. This record counts that finding, D5, as not applied.

## Part 2: the test vectors, the independent decoder and `doctor`

- **Date:** 2026-12-08 into 2026-12-09, by the session clock. The builders worked from 2026-12-08 into 2026-12-09; the two reviewers and the fixer worked on 2026-12-09.
- **Who:** agents working for the main Claude session. Five builder agents wrote the work: the test vectors; the independent decoder; a cross-check of the decoder against the vectors, which also extended the decoder; `doctor`; and the rule-coverage check. Two reviewer agents then tried to break it: one reviewed `doctor`; the other reviewed the vectors, the decoder and the rule-coverage check. A fixer agent, the "M1 fixer agent" of the specification's change log, applied their findings, wrote draft 4 of the specification and wrote this part from the reports. The owner has not reviewed it.
- **What was reviewed:** the golden test vectors of section 9 of `docs/format-spec.md` and the reference code that writes them; the independent decoder in `internal/specdecoder`; `cloudcrypt doctor`, which reads a vault folder offline (`Inspect` in `internal/store`, and `cmd/cloudcrypt`); and `TestRuleCoverage`, the check that ties every rule of the specification to a test (design 11.1).
- **Where the fixes are:** in the working tree of branch `m1-foundations`, not yet committed [repo]. The same change brings the specification to draft 4.
- **Beyond the gate:** the gate names key handling and parsers. `doctor` reads folders that anyone with access to the sync folder can change, so its review is a parser review; the vectors and the decoder test the format itself.

### In short

- The reviewers made 27 findings: 2 blockers, 8 major, 14 minor and 3 nits (counted from their reports).
- Both blockers and all 8 majors are fixed. 12 of the 14 minor findings are fixed; DOC-08 and DOC-11 are not applied. Of the 3 nits, DOC-12 is not applied and the other two are fixed.
- Each fix that changes behaviour has a test that was seen to fail and passes now, red first or red by mutation, except DOC-04 and ADV-13, each shown by a demonstration in a scratch copy (see their rows). Every red that needed the vectors rewritten ran in a scratch copy of the module, never in the repository. No vector changed: `make vectors` rewrote all 41 vector files byte for byte the same.
- The cross-check found no place where the reference code departs from the specification and no place where the decoder misread it, so no vector had to be regenerated for a defect.
- The builders and the reviewers listed 70 problems in the specification's text, many of them raised twice. Draft 4 applies 58 of them in full; "Specification issues and draft 4" says which 12 it does not, or only in part, and why.
- Three questions stay open for the owner, as open decisions of the specification: links and letter case for `keys/`, `packs/` and `log/` (decision 26); names that systems and sync tools write into folders (decision 27); and Windows cloud placeholders (decision 24, from Part 1). See "Open items".

### Words used here

Part 1's words apply. In addition:

- **Vector:** one folder of `testdata/vectors`, holding the inputs of one computation and its outputs, written by `make vectors` from the reference code (F-148, F-149). Thirteen vectors make the set.
- **Golden vault:** the vault folder of a vault vector (`vault-small`, `vault-conflict` or `vault-replaced-key`). Both decoders read it.
- **Listing:** the text a decoder writes from a golden vault, one line per segment, record, field and chunk (F-180). Each vault vector stores its listing as `expected.txt`.
- **Reference code:** the encoders of `internal/format` and the test helpers that write the vectors with them.
- **Independent decoder:** a second decoder, written from the specification alone, that imports nothing from this module (F-153; design 6.9).
- **Generator slip:** a wrong line in the reference code or in a vector's generator. `make vectors` regenerates the vectors from it cleanly, so the vectors still match their generator and `TestVectors` passes; only a test that reads the vectors another way can catch it.
- **Scratch copy:** a copy of the module outside the repository, in which a red run may rewrite the vectors.
- **Rule coverage, the gate:** `TestRuleCoverage` in `internal/archtest`. It fails when a rule of the specification is cited by no test and not listed in `ci/rules-later.txt`, and on the other faults that the "Rules" bullet of the specification's "How to read" section lists.

### Scope

| Area | Packages and files | Specification |
|---|---|---|
| `doctor` | `internal/store` (`inspect.go`, `inspect_report.go`, `open_unix.go`, `open_other.go`), `cmd/cloudcrypt`, the CI step "Doctor on the golden vault" | F-007, F-011, F-015 to F-021, F-074 to F-077, F-161, F-164; design 5.1 |
| Vectors, decoder and rule coverage | the vector tests and generators in `internal/format`, `testdata/vectors`, `internal/specdecoder`, `internal/archtest/rules_test.go`, `ci/rules-later.txt` | Section 9, F-100, F-153, F-180; design 6.9 and 11.1 |

### Method

- **Copies.** Each reviewer worked in its own copy of the module and changed nothing in the repository. The second reviewer ran every mutation in a copy of its own and checked, at the end, that every file it cites in the repository was byte for byte the same as its snapshot.
- **Mutations.** The `doctor` reviewer applied each of the 21 "Break it by" lines of the `doctor` tests (all turned their tests red) and 14 more mutations of checks no such line names. The second reviewer mutated the reference code and the vectors' generators (generator slips), the decoder's checks, the rule-coverage check, and copies of the specification.
- **Probes.** Short tests written in the reviewers' copies to show a defect: a named pipe swapped in for a folder while `doctor` runs; key files of 4 MiB; a seen-list entry naming a later segment. Probes are not in the repository.
- **The fixer** worked in the repository. For each finding it wrote or extended a test and saw it fail, either on the code as built (red first) or with the guarded code broken for a moment and then restored (red by mutation); each restored file was compared with a saved copy and found byte for byte the same. Every red that rewrote the vectors ran in a fresh scratch copy of its own. It then ran the checks under "Checks after the fixes".

### Findings: `doctor`

| Id | Severity | What was wrong | What happened |
|---|---|---|---|
| DOC-01 | blocker | `doctor` opened each folder of the vault folder with `os.Root.OpenRoot`, which waits on a named pipe (a file that blocks its reader until a writer comes). A pipe swapped in for `keys/`, `packs/`, `log/` or a shard folder after `doctor` looked at it, or given as the vault folder, made `doctor` hang for as long as the planter liked. The reviewer's race test hit it once in 91,411 runs. | Fixed. `doctor` reaches every entry through the one vault folder and opens a folder as a folder that never blocks (`O_DIRECTORY` and `O_NONBLOCK` on Unix), so a pipe fails at once; the path it is given must be a folder before it is opened. New `TestInspectNeverWaitsOnAPipe` (Unix): red first, all five cases "did not return within 10s" with the old way of opening folders; green now. New rule F-195. |
| DOC-02 | major | `doctor` kept every parsed key file, which holds a whole copy of the file, until it wrote its report, so memory grew with each key file planted: 64 key files of 4 MiB took about 396 MB. | Fixed. `doctor` keeps the header as read and the password slot's refusal, nothing else. New `TestInspectKeepsNoFileBytes`: red first (16 key files of 4,194,304 bytes left 62,933,392 more bytes in memory, against a limit of 4,194,304); green now. New rule F-196. |
| DOC-03 | major | No test guarded the checks that refuse an entry swapped after `doctor` looked at it: each of three could be removed with every test green. The comments credited `O_NOFOLLOW` with refusing links, but `os.Root` follows a link that stays inside its folder even with that flag. | Fixed. New `TestInspectSwapGuards` (Unix): a file swapped for a link to another file, a file swapped for a pipe, and a folder swapped for a link to another folder. Red by three mutations: without the identity check it read the other file's bytes; with no open flags it waited 10 s on the pipe; without the folder's identity check it listed the other folder. The comments now say that the identity check refuses a link and `O_NONBLOCK` keeps a pipe from blocking. |
| DOC-04 | minor | `TestRunDoctorGoldenVault` ran `doctor` on the checked-in golden vault itself, so a build that wrote to the vault folder would have destroyed the vector, which is untracked today. | Fixed. The test runs `doctor` on a copy and checks afterwards that the copy is unchanged. Shown in a scratch copy, with `doctor` made to open files for writing and truncate them: the test fails (exit 5) and the copied vector's key file and pack keep their SHA-256. No red-first run: the defect was the damage, which the reviewer showed. |
| DOC-05 | minor | No test pinned that `doctor` never runs Argon2id. The code was right. | Fixed. New `TestInspectRunsNoArgon2id`: two key files whose numbers are in range at the production floor (256 MiB, 3 and 4 passes); `Inspect` may allocate at most 64 MiB. Red by mutation (`UnlockPassword` called in `classifyKeyFile`: 536,911,992 bytes); green now. |
| DOC-06 | minor | Two boundaries of F-007 had no test: a file of exactly its type's cap, and a file that grows past the cap during the read. | Fixed. New `TestInspectExactlyAtCap`. Red by three mutations (the read capped one byte short; the size check with `<`; growth reported as "changed" instead of "too large"); green now. |
| DOC-07 | minor | `FuzzInspectFile` checked only one direction of F-018, so a key-file name pattern widened to accept a leading zero or a `fileGen` of 2^63 went unnoticed. | Fixed. The fuzz target also checks that a name that does not fit is never "not delivered yet", with the reviewer's two seeds. Red by both mutations (seeds 9 and 10); green now. |
| DOC-08 | minor | On a disk that ignores letter case, `doctor` reported "no key file" for a vault whose `keys/` had become `KEYS/`, while the folder store still read it. | Not applied. The question covers every reader and writer, not `doctor` alone: the folder store matches names as the system does in `List`, `Get`, `GetRange` and `PutNew`, and follows a link in place of `keys/`, `packs/` or `log/`, which `doctor` refuses. Recorded as open decision 26 of the specification, with the candidate rule. See open item 2. |
| DOC-09 | minor | A folder removed between the listing of its parent and its open made `doctor` exit 1, while a file removed the same way is skipped. | Fixed. Such a folder reads as empty. New `TestInspectFolderRemovedMeanwhile`; red by mutation (an item "no such file or directory"); green now. |
| DOC-10 | minor | Two of the choices `doctor` makes for F-077's caps had no test: the copies of one object count once, and each vault's key files are counted apart. | Fixed. New `TestInspectKeyFileCapsPerObjectAndVault`: an extra copy of the newest key file and a key file of another vault with a higher `fileGen` leave the same 8 files tried. Red by both mutations; green now. |
| DOC-11 | minor | Links and Windows reparse points are tested only on Unix; on Windows the code takes other branches, which no test reaches. | Not applied. A Windows test has to be seen red and green on Windows, and this pass ran nothing on Windows. See open item 3. |
| DOC-12 | nit | On Windows, a file named like a device (`nul`, `COM1`) would be reported as "could not be read", with exit 1, while the folder store skips it. Read from Go's source, not run. | Not applied. It is Windows-only, like DOC-11, and depends on whether readers consider such names at all (F-017). See open item 3. |

### Findings: the vectors, the decoder and rule coverage

| Id | Severity | What was wrong | What happened |
|---|---|---|---|
| ADV-01 | blocker | No test caught a writer that put the device tag in the clear in every segment's header (F-100), although three tests cite F-100: a generator slip that used the device tag as the segment's salt regenerated cleanly and passed everything. | Fixed. `TestVectorsNoPlantedPlaintext` also looks for every device tag the inputs state, and `TestSegmentRoundTrip` fails when a segment's header holds its device tag. Red in a scratch copy with that slip and `make vectors`: both tests fail, naming the segments and the tag; green now. |
| ADV-02 | major | The rules that ask for a fresh salt (F-049, F-060, F-087, F-099) had no test that could fail: a pack salt equal to its key id, a password slot's salt equal to the file salt, an all-zero segment salt and a constant `cutoff` salt each passed every test. | Fixed. New `TestVectorsSaltsFresh` reads every salt of every vector and fails when two structures share one or a salt equals a stated id or tag. Red in four scratch copies, one per slip, each after `make vectors`; green now. F-049 now defines a fresh salt. |
| ADV-03 | major | Ten of the thirteen vectors were never read from their inputs, so a wrong input or output passed every test: the reviewer stated the wrong salt in the slot vector, derived the `cc0/recovery` line from the vault key, and took the fingerprint from the wrong characters, all green. | Fixed. New `TestGoldenOtherVectors` in `internal/specdecoder` recomputes each of the ten vectors from its `inputs.txt` alone. Red by its own "Break it by" line and by each of the reviewer's three slips, each in a scratch copy after `make vectors`, where every `internal/format` test stayed green; green now. |
| ADV-04 | major | Nothing enforced that the independent decoder imports nothing from this module (F-153): an import of `internal/format` left every test green, because the import-graph test skips packages made only of test files. | Fixed. New `TestArchSpecDecoderIndependent` in `internal/archtest`. Red in a scratch copy with that import added (the decoder's own tests stayed green); green now. F-153 now says the decoder imports no package of this module. |
| ADV-05 | major | The decoder's keycheck check and both of its chunk-id checks could be removed with every test green: the golden vaults are valid, so they cannot show that a check exists. | Fixed. New `TestDecoderRefusesFailedChecks` builds small vaults, each with one fault behind a correct seal, which the decoder must refuse while naming the rule: a keycheck plaintext in the wrong order, a keycheck sealed under another key, an inline chunk and a pack frame under wrong chunk ids, and (with the new F-068 clause) a `cutoff` run whose device tag is all zero. Red by each of the reviewer's four mutations D10 to D13; green now. |
| ADV-06 | major | `TestRuleCoverage` failed on the branch: three lines of `ci/rules-later.txt` were stale (F-153, F-180 and F-164 now have tests), and four tests of `internal/seal` cited no rule. | Fixed. The three lines are gone; F-164 is split, and `doctor`'s offline half is the new F-186, which `doctor`'s tests cite. The four seal tests check the package's interface, which draft 4 states as new rules F-192 to F-194; decision 25 records the alternative, a "Rules: none" line, for the owner. `TestRuleCoverage` passes now. |
| ADV-07 | major | `TestVectors` checked F-149 against its own copy of the vector table: a row added to the specification's table passed. | Fixed. `TestVectors` reads the table and the input names from section 9 and fails when they differ from the reference code's. Red in a scratch copy with a row and an input name added to the specification; green now. |
| ADV-08 | minor | A rule written other than as a bullet that begins with its bold number (in a numbered list or a table) escaped the gate. | Fixed. The gate reports any bold rule number outside a rule bullet. Two new planted cases; red by mutation; green now. |
| ADV-09 | minor | A citation in a test file that no system builds, such as one marked `//go:build ignore`, counted as coverage. | Fixed. The gate asks the go tool's own rules (`go/build`) whether any of six systems builds each test file; one that none builds adds no citation, and each "Rules:" line in it is reported. A new planted case; red by mutation; green now. |
| ADV-10 | minor | The later list accepted the current milestone, M1, and F-109 was cited by a test that checks only F-110's caps. | Fixed. A later line must name a milestone after M1. F-109 left that test's "Rules:" line and is listed for M2, the commit path. A new planted case; red by mutation; green now. |
| ADV-11 | minor | The SC-21 walk found only whole markers: part of a marker in a stray file, or a password, passed. | Fixed with ADV-01: the walk looks for every run of 12 bytes of each marker and for every password the inputs state. Red in a scratch copy with stray files holding 17 bytes of a marker, a device tag and a password; green now. |
| ADV-12 | minor | No golden listing shows a sequence number or record index of 10 or more, so a decoder that printed them in hexadecimal passed. | Fixed without changing a vector: the decoder's built vault (`TestSyntheticVault`) gains a segment with sequence number 12 and 11 records. Red by the reviewer's mutation, for the sequence number and for the record index; green now. Vectors change only with the format, so no golden vault was changed for coverage. |
| ADV-13 | minor | `make vectors` left `doctor`'s golden report stale, so a real change of the vectors would fail `TestRunDoctorGoldenVault`. | Fixed. `make vectors` then rewrites the report through the test's own flag. Shown in a scratch copy: after a change of the vectors, the old target left that test red and the new one green. |
| ADV-14 | nit | A comment said the vectors' passwords are written with escapes; they were literal accented letters. | Fixed. They are written with `\u` escapes, so the comment is true; `TestVectors` shows that no vector byte changed. |
| ADV-15 | nit | `TestVectorsNoPlantedPlaintext` cited F-013 to F-015, which it does not check. | Fixed. It cites F-093 and F-100; other tests cite the three. |

### Other changes the fixer made

These answer the builders' requests or make draft 4's wording true; none is a review finding.

- **Allowed edges.** `edges.txt` gains the six import edges `doctor` needs (from `cmd/cloudcrypt` to `internal/seal` and `internal/store`, and from `internal/store` to `internal/format`, `internal/names`, `internal/seal` and `internal/wire`). All go downward in design 5.2's order; the order and the third-party list did not change. The independent decoder needs no edge, since the import-graph test skips packages made only of test files [repo].
- **Rules split by milestone.** Where M1 code does one half of a rule and a later milestone the other, draft 4 splits the later half into a new rule listed in `ci/rules-later.txt`: F-187 (from F-042), F-188 (F-018), F-189 (F-031), F-190 (F-069), F-191 (F-083) and F-197 (F-108). `doctor`'s offline refusal became F-186 (from F-164).
- **Code changed so that draft 4 is true**, each red first:
  - F-068: a `cutoff` run whose device tag is all zero is refused, by the reader, by the encoder and by the independent decoder. A new case in `TestKeyFileOpenedBlocksChecked`, and one in `TestDecoderRefusesFailedChecks`; each failed before the change.
  - F-077: `UnlockWithPassword` tries key files of an equal `fileGen` in ascending order of object id, and the copies of one object once, as `doctor` does. New `TestUnlockWithPasswordOrder`; it failed before the change.
- **Tests added for wording that the code already met**, each red by mutation: F-058's order of block checks (two cases in `TestParseKeyFileRefusals`), and F-195 for the folder store (new `TestFolderNeverWaitsOnAPipe`).
- **Scenario SC-04** now names the key-file, caps and `doctor` tests that cover it; it stays partial until a refused file is shown not to be recorded (M2). The fixer saw the two "Break it by" lines it newly quotes from `internal/format` turn their tests red; the `doctor` reviewer saw the two from `doctor`'s tests do so.
- **Documents.** `CONTRIBUTING.md` (how tests cite rules, and what `make vectors` does), the package comment of `internal/archtest`, and the `Makefile`'s `vectors` target.

### Specification issues and draft 4

The builders and reviewers raised 70 issues in the specification's text, many of them twice. Draft 4 applies 58 of them in full. The table lists the other 12, not applied or applied only in part; the change-log entry of draft 4 in section 13 names the report behind each change it made.

| Source | Issues | Not applied |
|---|---|---|
| Vectors builder | 13 | None. Its F-153 wording was overtaken by the cross-check's. |
| Independent-decoder builder | 16 | Issue 14, new listing lines for keys and retired keys: the cross-check's tests already check the key files of every golden vault against the bytes, and the new lines would change every listing and both decoders. |
| Cross-check | 10 | None. |
| `doctor` builder | 9 | Its F-164 proposal only in part: F-186 counts key files refused by F-027 or F-030, not one of another format major (F-025), whose minor `doctor` never reads (decision 32). Its proposal on links in place of `keys/`, `packs/` and `log/` became open decision 26. |
| Rule-coverage builder | 5 | The "Rules: none, <reason>." form: it would loosen design 11.1's gate, so draft 4 adds rules F-192 to F-194 instead and leaves the choice to the owner (decision 25). |
| `doctor` reviewer | 8 | Letter case (open decision 26) and names that systems write (open decision 27), both for the owner. Which Windows reparse points count as regular files (F-017): left as open decision 24, which waits for a check on a real OneDrive folder. A sentence in `doctor`'s summary when a key file is not tried: a wording of output, with no defect behind it, for M4's friction review of `doctor`. Three proposals for design 5.1 (exit 1 when something could not be read, online-only files, and a folder handle on Windows): the design changes only by dated notes after a delta check, which is not the fixer's to make. |
| Vectors and decoder reviewer | 9 | Requiring a golden segment of 11 records: done in the decoder's built vault instead, because vectors change only with the format. |

### Checks after the fixes

Run by the fixer on 2026-12-09, on macOS (arm64) with Go 1.26.0:

- **Before any change:** `go build ./...` passed. `CGO_ENABLED=0 go test -count=1 ./...` failed only in `internal/archtest`: `TestArchAllowedEdges` (the six edges above) and `TestRuleCoverage` (the four seal tests and the three stale lines of ADV-06).
- **Format:** `gofmt -l` over every Go file outside `vendor/` printed nothing.
- **Vet:** `go vet ./...` passed for darwin/arm64, linux/amd64 and windows/amd64.
- **Tests:** `CGO_ENABLED=0 go test -json -count=1 ./...` exited 0, and the must-run check printed "mustrun: ok: 12 listed packages ran 604 tests, none skipped or failed".
- **Race detector:** `CGO_ENABLED=1 go test -race -count=1 ./...` passed in all 12 test packages.
- **Vectors:** `make vectors` passed, and the SHA-256 of each of the 41 vector files and of `doctor`'s golden report was the same before and after; `git status` showed the same untracked folders before and after.
- **Fuzz smoke:** `bash ci/fuzz.sh 10s` passed for all 21 targets of `ci/fuzz-targets.txt`, and wrote no new corpus file.
- **The CI step "Doctor on the golden vault",** taken unchanged from `.github/workflows/ci.yml` and run with `bash -eo pipefail`, exited 0: the report on a copy of the golden vault equals the checked-in one, and with a byte appended to a copied pack `doctor` exited 5 and printed that pack's "not delivered yet" line.
- **Private names:** a search of all 85 changed or new files for private project names, local paths and network addresses found nothing.

### Fuzzing

`FuzzInspectFile` is the one new fuzz target. Its builder ran it for 120 seconds (about 49.3 million inputs) and the `doctor` reviewer for 45 seconds (24,182,494 inputs); neither found a failure. The fixer's smoke run gave every target 10 seconds and kept no counts. Counts from different runs are not comparable [judgement]. The independent decoder has no fuzz target; it reads only the golden vaults and the vaults its tests build.

### What was not checked

- **Hosted CI.** Nothing in this pass ran on GitHub's hosted runners.
- **Linux and Windows.** The new and changed tests ran on macOS only. Code for Linux and Windows was vetted, and the `doctor` builder compiled its test binaries for both, but none ran there. `doctor`'s handling of links and reparse points on Windows (DOC-11, DOC-12) and its use of `os.Root` there are unchecked.
- **The builder's fingerprint.** The vectors builder gave one fingerprint for all 41 files without saying how it was taken; the fixer could not reproduce it by five likely methods. `TestVectors`, which regenerates every vector and finds no differing byte, is the check that holds.
- **A seen-list entry that names a later segment of its tag** passes every test; no reader can check it from the bytes. Draft 4 makes it the writer's duty, F-197, listed for M2.
- **Two checks have no writer-side red:** the reference encoder refuses an inline chunk that no entry names (F-113), and its vault writer fails on a misnamed segment, so the decoder's checks of both are defence in depth (cross-check).
- **Timing.** That `seal.Equal` takes the same time whatever its inputs is checked by review only (F-192).
- **Modules.** No `go get`, `go mod tidy` or `go mod vendor` ran, and `go.mod`, `go.sum` and `vendor/` did not change.

### Open items

1. **The seal tests' rules (decision 25).** Draft 4 states the interface of `internal/seal` as rules F-192 to F-194, so that its four interface tests cite a rule, as design 11.1 asks. The alternative is to let a test say "Rules: none" with a reason, which loosens the gate. The owner decides.
2. **Links and letter case for `keys/`, `packs/` and `log/` (decision 26).** `doctor` matches the three names exactly and never follows a link in their place; the folder store follows the system. The candidate rule makes every reader and writer match exactly and refuse links, so every device gives the same answer; it is to be settled before M2's engine reads and writes through the store.
3. **Windows.** DOC-11 and DOC-12 need a Windows run: a junction and a symbolic link in place of `packs/`, a shard folder and a key file, and a file named like a device. The smallest next check is to run the `internal/store` tests on the hosted Windows runner, then add those cases with a red and a green seen there. Decision 24 (cloud placeholders) is still open from Part 1.
4. **Names that systems and sync tools write (decision 27).** `Icon` with a carriage return, `desktop.ini` and `Thumbs.db` are read as vault files today, so one in `keys/` makes `doctor` report damage. Skipping them widens what readers ignore; the owner decides.
5. **The design's section 5.1.** The `doctor` reviewer proposed three sentences for it: exit 1 when something could not be read, what `doctor` does with online-only files, and that on Windows its open handle keeps the vault folder itself from being renamed [recall]. They need a dated note and a delta check.

### How this record was checked

- This part was written on 2026-12-09 by the fixer agent, from the five builders' reports, the two reviewers' reports and its own runs. Those reports are not in the repository. Every finding of the two reviews is in the tables above.
- Checked in the repository [repo]: every test this part names exists. The fixer saw the "Break it by" line of each test it added turn that test red, and that of `TestRunDoctorGoldenVault`, whose body it changed; in the tests it only extended, it saw each new case or check red. Every other "Break it by" line rests on its author's or a reviewer's run. The change-log lines it refers to are in section 13 of `docs/format-spec.md`.
- Not repeated: the reviewers' own runs, probes and fuzzing; their results are as their reports give them.
