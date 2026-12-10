# Reviews of M2's slices

M2 is built in eight slices (design `docs/design-m2-tree-and-commit.md`, section 12), and each is reviewed on its own before it is committed. This file keeps one record per slice: what was reviewed, how, every finding with its severity after the skeptic, and what was done about it. The finding ids are the ones the dated notes in the designs and the specification cite. Severities: BLOCKER (data loss, a security hole, or a broken rule that would ship), MAJOR (a wrong result in a reachable case, or a test whose claim is false), MINOR (a real but small defect, or a misleading comment or label), NOTE (worth knowing, no defect).

## Slice 1, groundwork

**Date:** 2026-12-09. **Register:** a record of findings and of the changes made for them. **Reviewed:** the uncommitted working tree on top of commit `1353514`: specification draft 5 (`docs/format-spec.md`, rules F-198 to F-235 and their notes, amendments to F-084, F-102, F-176 and F-185) and `ci/rules-later.txt`; the additions to `internal/format`, `internal/names`, `internal/store` and `internal/platform`; and the dated notes in both design documents.

**How it was built.** Four builder agents in parallel, each on its own files: the specification, the notes beside the main design, `format` with `names`, and `store` with `platform`. Each new test was run red against a stub or the old code, then green. The main Claude session then made these changes, each test red first: `doctor` uses `format.KeyFilePath` and `format.ParseKeyFilePath` (condition M2R-51); `doctor` takes a folder that is also a reparse point but not a link as a folder, as the store does (`TestDoctorFolderModes`); the design's `ReadObjectHeader` became `ReadPackHeader` and `ReadSegmentHeader`, since F-020 checks the magic against the folder's type (`TestReadObjectHeaders`); `store.LayoutChecker` with `Folder.CheckLayout`, and `PutNew` refusing with `ErrLayout` when an entry that is not a folder has a kind folder's exact name (`TestCheckLayout`); and F-084's offer to join made explanation.

**How it was reviewed.** Four lenses in parallel, each read-only in the repository: code correctness and security; the specification against the M2 design and its notes, including F-209's collision key checked byte for byte against `names.CollisionKey`; the dated notes; and mutation, which applied the "Break it by" change of every new test in a scratch copy and ran it. Then a skeptic tried to refute every finding. All agents were Opus 5.5, so their agreement is not independent evidence.

**Counts.** Filed: 34 (MAJOR 1, MINOR 24, NOTE 9). Confirmed by the skeptic: 33 (MINOR 22, NOTE 11); it lowered the MAJOR to MINOR and three MINOR findings to NOTE. Refuted: 1. No BLOCKER and no MAJOR survived.

**What the checks found sound.** The mutation lens applied the "Break it by" line of every new or changed test in `format`, `names`, `platform` and `store`, and each went red as claimed. The two exceptions: the Windows junction test, which cannot run on macOS, and one line, which a plain text edit cannot apply. It also tried three breaks of its own (a held segment whose block does not authenticate, a store that follows a link, an atomic write that renames before it flushes), and a test caught each. The specification lens found F-209's collision key equal to `names.CollisionKey` on every code point and on 600,000 random strings, except for the placement of U+034F (finding spec/f209-cgj-insertion-not-uax15).

| Finding | Severity | What was done |
|---|---|---|
| code/link-swap-after-layout-check | MINOR | Stated as a residual in the docs of `PutNew`, `List` and `Get` and in M2 design 13.1: a folder swapped for a link between the store's look by name and its use by path is followed once. A pack written that way is never named by a segment, since the commit checks its packs are present first. Closing it needs every step done relative to one open folder, which create-only rename does not offer portably. |
| code/irregular-file-named-as-link | MINOR | Fixed: an entry of a kind folder's exact name that Go reports as irregular is named "a link or another special entry", since a junction and a reparse-point file share that mode. |
| code/junction-test-doc-wrong-about-putnew | MINOR | Fixed: the comment of `TestLayoutJunctionIsNotAFolder` now says which check tells a link from a non-folder, and its `PutNew` check also asserts the error names the entry as a link. |
| code/pipe-swap-after-check-untested | MINOR | Fixed: `Folder.readDir` reads through the seam `readFolder`, and `TestFolderListNeverWaitsOnASwappedPipe` swaps `keys/` for a named pipe after `List` looked. Its "Break it by" change (a blocking open) made it fail after 10 seconds in a scratch copy. |
| code/readpackheader-short-input-class | NOTE | A note beside M2 design 5.7: a header refusal of a correctly named pack read by range is "not delivered" until the whole pack's hash is checked (F-020, F-163). For the engine slices. |
| code/root-listing-per-call | NOTE | No change. Every store call reads the vault folder's entries, about 11 to 24 µs [measured by two reviewers on one Mac]. Slice 8's start-up benchmark measures it; the remedy, one look per listing, is named in the finding. |
| spec/f209-cgj-insertion-not-uax15 | MINOR (filed MAJOR) | Fixed: F-209 states the U+034F rule the norm package applies, not UAX #15's process. Checked under Go 1.26 against `names.CollisionKey`: every code point before 30 and before 31 U+0301, every code point alone and between two runs of marks, and 300,000 random strings, with no difference. Four wrong readings of the rule each differ on these inputs. Unicode 17 tables (Go 1.27) were not checked. |
| spec/f226-m2r5-refusal-not-limited-to-damaged-anchors | MINOR | Fixed: F-226's M2R-5 refusal applies only when `anchors` must be rebuilt; a note beside M2 design 7.7 step 1 says the same. |
| spec/f198-non-folder-entry-not-covered | MINOR | Fixed: F-198 also covers an entry of the exact name that is not a folder; notes beside M2 design 5.2 step 1 and 10.1. |
| spec/f213-stored-copies-not-counted | MINOR | Fixed: F-213 and F-223 say an unlocker is also tried on the device's stored copies of its current keys' key files, and one that opens only such a copy opens the vault read-only as an older vault. |
| spec/f230-discarded-heads-only-with-group-base | MINOR | Fixed: M2R-22's widening is its own sentence for every `put` and `delete`; the M2R-4 sentence gains its two limits. |
| spec/f232-estimate-counts-only-file-records | MINOR | Fixed: the estimate counts every change's record and the discards M2R-3 adds. |
| spec/f229-parents-not-excluded | MINOR | Fixed: F-229 compares the heads of each change's own node, never its parent (M2-D13). |
| spec/f233-held-segments-not-delivered | MINOR | Fixed: a segment held under F-036 or by the merge hold counts as delivered; a note beside M2 design 5.6. |
| spec/f084-offer-to-join-still-in-rule | MINOR | Fixed: the sentence stands after the rule as explanation. |
| spec/missing-judgement-labels | MINOR | Fixed: [judgement] added in F-216, F-220 and F-230. |
| spec/rules-later-lines-name-tests-that-cannot-cite | NOTE | Fixed: a comment in `ci/rules-later.txt` says those tests add their citation in the slice that removes the line. |
| spec/f222-report-only-end-ignores-vault-id-cause | NOTE | Fixed: report-only lasts while either cause holds. |
| spec/decision-13-accepted-as-a-whole | NOTE | Fixed: the acceptance covers only the cap of 256 base ids. |
| spec/judgement-choices | NOTE | No change: none of the specification writer's [judgement] choices (F-209's naming order, F-210's names, F-211's syntax, F-202's waiting content) contradicts the design; slice 2's code and independent decoder confirm or correct them. |
| spec/f217-and-while-reads-as-and | MINOR | Refuted: the specification's own convention reads "when A; and while B" as two cases. |
| notes/d34-no-note-beside-m7-gate | MINOR | Fixed: a note beside the correction to main design 8.5. |
| notes/d28-refusal-judged-again-no-note | MINOR | Fixed: notes beside main design 8.5's follow-up and 7.2. |
| notes/d39-invariant-2-and-fuzz-trees-no-note | MINOR | Fixed: notes beside main design 11.2 and 11.4. |
| notes/general-note-overclaims | MINOR | Fixed: notes for M2-D18, M2-D7, M2-D5, M2-D53 and M2-D71, and, from a pass over all of M2-D1 to M2-D73, for M2-D9, M2-D32 with M2-D64, M2-D44, M2-D67 and M2-D41. |
| notes/d27-narrows-r7-18-no-note | MINOR | Fixed: a note beside R7-18. |
| notes/f198-non-folder-errlayout | MINOR | Fixed with spec/f198-non-folder-entry-not-covered. |
| notes/checklayout-names-every-overclaim | MINOR | Fixed: the code comments and the note say `CheckLayout` names, for each folder, the first entry found in its place. |
| notes/d7-void-discards-not-beside-7-1 | NOTE (filed MINOR) | Fixed with notes/general-note-overclaims. |
| notes/d19-note-names-one-exit | NOTE | Fixed: the note names both ways out. |
| notes/d2-decision-8-already-accepted | NOTE | Fixed: the note says the specification change accepts decision 8. |
| mutation/junction-test-putnew-claim | MINOR | Fixed with code/junction-test-doc-wrong-about-putnew. |
| mutation/layoutchecker-not-asserted | NOTE (filed MINOR) | Fixed: `var _ LayoutChecker = (*Folder)(nil)`. |
| mutation/fuzzsegment-seeds-skip-auth-failure | NOTE | Fixed: `FuzzSegment` gains a seed whose block does not authenticate and a held segment. |

**After the fixes.** The full check ran with exit 0 (`go vet` for macOS, Linux and Windows; every test; the must-run list: 12 packages, 629 tests, none skipped or failed). Neither design document has a removed word (`git diff --word-diff`). In the specification, the only lines at the previous commit that changed are the four amended rules, the opening paragraph and the "Labels" bullet.

**Not checked.** Nothing ran on Windows: the junction test and the Windows branches of the layout tests were compiled only. CI's Linux and Windows runs come when the branch is pushed. The case-sensitive branches ran only on a case-sensitive disk image made by a builder and a reviewer, not on this repository's CI. Fuzzing ran 20 to 40 seconds per changed target. The Unicode 17 tables were not checked.

## Slice 3, device-local state

**Date:** 2026-12-09. **Register:** a record of findings and of the changes made for them. **Reviewed:** the uncommitted working tree on top of commit `43615f1`: `internal/state` (every file kind of design 6.1 to 6.4 with its notes, the manifest of M2R-25, the write-once facts files of M2R-9 and M2R-12, `accepted`, the streamed cache, and `state.Log`, the tree's history file of the memory layout's decision L-6), and one line each in `internal/archtest/edges.txt`, `ci/must-run.txt` and `ci/fuzz-targets.txt`.

**How it was built.** One builder agent. It wrote the tests beside the code, not before it, so their first runs passed; it then showed each of the 40 tests red by applying the change its "Break it by" line names to the real file, running the test alone, and restoring the file, checked by SHA-256. That is CONTRIBUTING's step 2 ("neutralise it for a moment, see the right red, then restore it"), not its step 1 ("Write the test first"); the departure is recorded here. The planted-bug signal of design 11.5: with the build tag `cloudcrypt_plant_state_bug`, which drops one length check, `FuzzDecode` found the bug in 1.19 seconds from an empty corpus.

**How it was reviewed.** Four lenses in parallel, read-only in the repository, each running code only in its own scratch copy: durability and crash safety; decoding safety; fitness to the design; and mutation. Then a skeptic tried to refute every finding. All agents were Opus 5.5.

**Counts.** Filed: 30 (MAJOR 6, MINOR 15, NOTE 9). Confirmed by the skeptic: 29 (MAJOR 4, MINOR 14, NOTE 11). Refuted: 1. Three of the four MAJOR findings are one defect seen by three lenses.

**The review's fixes.** One fixer agent, each fix red first: the test written first and run against the old code, or, where the code was already right, red under its break in a scratch copy. Logs of the red runs: kept outside the repository with the session's scratch files.

| Finding | Severity | What was done |
|---|---|---|
| durability/manifest-written-mark-lost | MAJOR | Fixed. A crash after a durable file's first save wrote both copies, but before the manifest marked it written, left it "being written" for good, so a later loss of both copies loaded as empty: the silent reset M2R-25 forbids. A Load that finds the file now marks it written (a failed mark fails the Load; a read-only Dir writes nothing), and after any failed manifest write the manifest is read back from disk, or marked unknown so that every durable Load and Save fails until it can be read. Four tests in `manifest_test.go`, red on the old code for all eight durable kinds. |
| fitness/manifest-being-written-survives-load | MAJOR | The same defect; fixed with it. |
| mutation/being-written-never-upgraded | MAJOR | The same defect; fixed with it. |
| fitness/retired-key-holder-fills-capped-files | MAJOR | Partly settled. A holder of a retired key can push `refused`, `anchors` or `keyfiles` past state's caps, and a Save over a cap stops the refresh. Budgets for the engine, which decides what to record, are written as dated notes beside design 6.2's rows; state keeps its caps as a backstop and gains a "versions unknown" flag for refused segments. Two budgets do not yet fit the caps: 16 key files of the largest size (4 MiB, F-086) come to 67,108,932 bytes, over `keyfiles`' 64 MiB cap, and `refused`'s cap of 65,536 segments is reached at about 12.8 MB, before its 32 MiB step. Both are marked "Residual, not yet decided" in the notes; the main session decides them before the code of slices 4 and 6, which write those files, with a note beside F-218. |
| fitness/caps-reached-in-long-legitimate-use | MINOR | Budgets written as dated notes: `accepted` records an overflow per segment as "versions unknown" instead of failing; at most the 16 most recent abandoned lines are kept per sequence number (beside design 4.9). The engine enforces them (slices 4 and 5). |
| durability/unreadable-copy-reported-damaged | MINOR | Fixed: a copy that cannot be opened or read returns that error, wrapped so `errors.Is` sees it, instead of `ErrDamaged`; an unreadable manifest fails Open with its cause. |
| decoding/io-error-reads-as-damaged | MINOR | Fixed with it, for facts files too. |
| decoding/fuzz-bound-summed | MINOR | Fixed: each decode in `FuzzDecode` is held to its own bound; the reviewer's break, red only now. |
| decoding/cache-early-stop-unpinned | MINOR | Fixed: a damaged cache read that stops early must give `ErrNoCache`. |
| mutation/cache-early-stop-hash-unverified | MINOR | The same as the previous one. |
| fitness/no-api-to-list-or-remove-facts | MINOR | Fixed: `Dir.FactsIDs` and `Dir.RemoveFacts` (refused on a read-only Dir; never removes a file of a newer schema). |
| fitness/refused-put-bases-unknown-unrepresentable | MINOR | Fixed: `BaseKnown` on refused versions, with notes beside design 7.5 and 5.1. |
| fitness/seen-entry-has-no-modtime | MINOR | Fixed: `ModTime` on seen entries, with a note beside design 6.2's seen row. |
| mutation/damaged-manifest-uncaught | MINOR (filed MAJOR) | Fixed: a test damages both manifest copies. |
| mutation/own-folder-scan-uncaught | MINOR (filed MAJOR) | Fixed: a test of a manifest lost beside `own/` files only. |
| mutation/facts-second-copy-repair-uncaught | MINOR | Fixed: a test of the second copy's repair. |
| mutation/facts-write-once-clause-uncaught | MINOR | Fixed: a test of the write-once check beside a damaged first copy. |
| mutation/closed-claim-broader-than-checked | MINOR | Fixed: the test calls every Dir method after Close. |
| durability/caps-and-names-belong-to-schema-1 | NOTE | Fixed: comments say that changing a cap or the durable names needs a schema version bump. |
| durability/stray-relative-folder-from-red-step | NOTE | Fixed: the empty folders a red run left in the source tree are removed, and the test now runs in a temporary folder. |
| decoding/leftover-relative-folder | NOTE | The same as the previous one. |
| fitness/stray-folder-from-red-run | NOTE | The same as the previous one. |
| mutation/red-run-leftover-in-tree | NOTE | The same as the previous one. |
| decoding/loadfacts-decodes-both | NOTE | Fixed: the second copy is decoded only when it differs. |
| fitness/seen-tags-has-no-recency | NOTE | Fixed: the order of last merge is documented and tested. |
| mutation/production-writer-unpinned | NOTE (filed MINOR) | Fixed: a test that a Save replaces the file rather than writing in place. |
| mutation/rebuildable-doc-lists-untested-case | NOTE (filed MINOR) | Fixed: the test's doc. |
| mutation/copy-order-unpinned | NOTE | Fixed: a test of the write order (manifest before a new file, `<name>` before `<name>.2`). |
| mutation/crc-length-coverage-unpinned | NOTE | Fixed: a golden test of the history file's frame and its CRC-32C. |
| fitness/log-scan-reuses-block-buffer | MINOR | Refuted: `Log.Scan` states that a block is valid only until its callback returns, which the layout's API allows. |

**After the fixes.** The full check ran with exit 0 (`go vet` for macOS, Linux and Windows; every test; the must-run list: 13 packages, 725 tests, none skipped or failed); `go test -race` of `internal/state` passed; `FuzzDecode` ran 30 seconds over 1,198,784 inputs without a failure.

**Not checked.** Nothing ran on Linux or Windows; the Windows test build was compiled only. The tests of unreadable copies skip when the process can read a mode-0 file, as root can. The two budgets above are open until slices 4 and 6.
