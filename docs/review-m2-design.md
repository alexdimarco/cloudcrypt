# Delta check: M2 milestone design (tree and commit)

**Date worked on:** 2026-12-09, from the session environment. **Register:** a finding, by reading; nothing was run, and no M2 code exists yet. **Document reviewed:** `docs/design-m2-tree-and-commit.md`, draft 2, at commit `ab1287a`, SHA-256 `749cdc85d1e5345cb6c2c1ce0bc53f73db001db6fdc56ca949484fa3a0ba8848`. Its sources: `docs/design-alpha-architecture.md`, `docs/format-spec.md`, `docs/scenarios.md` and `docs/review-alpha-architecture-predesign.md`. The conditions below are applied as dated notes in that file, so its hash no longer matches the one reviewed; its word diff shows only added notes.

**Process:** the 10-lens delta check that design section 12 asks for in the M2 row and `CONTRIBUTING.md` asks for before code: 10 lenses in 5 pairs (1 purpose, 2 focus, 3 durability, 4 usability, 5 integration, 6 security, 7 failure domains, 8 migration, 9 cost, 10 honesty); a re-check of the reader side of the 2026-12-08 correction notes, which stands in for the owed re-check as M2-D53 says; a skeptic that tries to refute every finding and keeps only what it cannot refute; one rescue pass over every confirmed MAJOR or BLOCKER; and this synthesis.

**Who ran each pass:** five lens-pair finders (`purpose-focus`, `durability-usability`, `integration-security`, `failure-migration`, `cost-honesty`); one re-check agent; one skeptic; one rescue agent, for all fourteen unique confirmed MAJOR findings; one synthesis agent, which wrote this file and the notes in the design for the main Claude session, which reads and commits them. All were Opus 5.5. The skeptic, the rescue agent and the re-check agent ran at high effort. Every pass but the synthesis was read-only.

## Counts

Severity labels are the skeptic's unless "filed".

- **Filed:** 88 findings (MAJOR 16, MINOR 51, NOTE 21). By finder: purpose-focus 14, durability-usability 19, integration-security 15, failure-migration 12, cost-honesty 14, and the re-check 14 (6 partial items and 8 new problems).
- **Skeptic:** 80 confirmed (MAJOR 20, MINOR 44, NOTE 16) and 8 refuted (all NOTE by then; filed as 6 MINOR and 2 NOTE). Among the confirmed it raised 4 from MINOR to MAJOR and 7 from NOTE to MINOR, and lowered 4 from MINOR to NOTE. It found no BLOCKER.
- **Duplicates merged:** 19 (listed below). **Unique confirmed:** 61 (MAJOR 14, MINOR 31, NOTE 16), numbered M2R-1 to M2R-61: MAJOR first, then MINOR, then NOTE, each in the order of the skeptic's verdicts.
- **Rescues:** 14, one per unique MAJOR. 13 DISSOLVED_BY a design change; 1 PARTIAL (M2R-11, memory). None raised a new owner question.
- **Re-check of the 2026-12-08 corrections:** 39 items: 27 APPLIED, 6 PARTIAL, 6 NOT_READER_SIDE. 8 new problems (MAJOR 2, MINOR 3, NOTE 3), which became or joined M2R-13, M2R-14, M2R-17, M2R-30, M2R-42, M2R-45, M2R-60 and M2R-61.
- **Notes written in the design:** 171: 170 for conditions (every MAJOR and MINOR, and five NOTE-level ones where one line avoids a wrong reading) and one under section 0's "Draft 2" bullet.

## Verdict: GO_WITH_CONDITIONS

No BLOCKER. As drafted, the design could lose or hide data in ways its own tests would not catch: a conflict copy rendered in a folder no device shows (M2R-2); deleting a file and its copy bringing both back (M2R-4); a move of a collapsed file that no reader accepts (M2R-3); versions dropped from the accept-folder list after a cache rebuild or a crash (M2R-9); a walk that stops at a segment it already merged (M2R-8); and a thief's change that gets through the hold or stays shown (M2R-13, M2R-14). An old password could bring a retired key back (M2R-5), and the only exit from an older vault could fail for good (M2R-6, M2R-7). The design also loosened F-096 without the owner, on a premise that was false (M2R-1), and understated its memory and per-commit write costs (M2R-11, M2R-12). Thirteen of the fourteen MAJOR findings are dissolved by changes now written beside the text. The fourteenth, memory, is reduced and moved into slice 2, where it is measured before later slices build on it. Code may start, slice by slice, once the main session accepts these notes; slice 2 waits for a short review of its memory layout (M2R-11), and the slices section 12 now names wait for the owner's answers.

## Questions for the owner

1. **A file renamed on one device while another edits it** (design decision 15). You see the edited file under its old name and the renamed one as a conflict copy, or the other way round. **Recommended: accept.** Nothing is lost; merging the two can come later. Waits on it: SC-24's test.
2. **A folder deleted on one device while another adds a file to it.** **Recommended: the folder comes back, holding only the new file.** New consequence (M2R-49): the folder keeps its old name, so a new folder the person made with that name meanwhile is shown with a suffix, such as "Taxes (1a2b3c4d)". Waits on it: step 7 of the merge.
3. **The rules for a lost device's later writes, as M2 builds them (Ruling A, reader side).** **Recommended: accept.** New in the question (M2R-16, M2R-32): M2 never retires the key a device is using, and it judges a refused change again when the key files change, so a refused change can later come back, where the design treated refusal as final. One more gap is left for M7: a stolen device that still holds the current key, before you replace it, can make every device read-only for good, and the replacement that would cure it is itself blocked. Waits on it: slice 6.
4. **Skipping `Icon`, `desktop.ini` and `Thumbs.db` in the vault's folders** (specification decision 27). **Recommended: yes, skip exactly those names and list them as notes.**
5. **New (M2R-19): a file this device already merged comes back at a different size.** Design 6.6 stops all changes at once; the M2 design waits 24 hours first, so online-only files of OneDrive or iCloud do not stop a vault. **Recommended: accept the 24-hour wait** [judgement]: the file's changes are already merged here, so waiting loses nothing, and a file that stays wrong is still caught. If no, the vault stops at once, as the design says.

## Conditions

Lens numbers as in the process line; "re-check" marks a problem the re-check found. "With" names duplicates merged into the finding. "Where applied" lists every place a dated note was added in `docs/design-m2-tree-and-commit.md`; "review only" means a NOTE-level condition kept here, for the slice that touches the text.

| Condition | Finding | Lens | Section | Severity | Condition | Where applied |
|---|---|---|---|---|---|---|
| M2R-1 | purpose-focus/dedup-trust-window-not-owners (with integration-security/dedup-window-heal-never-triggered) | 1, 2 | 4.4; M2-D63; 13.1 item 12 | MAJOR | Withdraw the 10-minute dedup trust: check F-096 and F-114 once in every commit that reuses a pack or segment; drop "until M3 heals them", which was false; measure the cost in 9.4. | applied, notes beside: 4.4, placement item 2; 4.4, placement item 3; 5.4.1 table; 9.4; 11.1, first paragraph; 11.6, Batches and files; 12, slice 5; 13.1 item 12; 14, M2-D63 |
| M2R-2 | durability-usability/conflict-copy-in-unrendered-folder | 3, 4 | 3.3 steps 6 to 8 | MAJOR | Start the kept-for-children walk from every kept group's representative, and place conflict copies by step 8's cases, so a conflict copy never renders in a folder no device shows. | applied, notes beside: 3.3 step 6, representative bullet; 3.3 step 7, kept for children; 3.3 step 8, opening paragraph; 3.4, Canonical; 1.4, M3 bullet; 11.1 table; 11.4 table; 11.6, Tree |
| M2R-3 | durability-usability/group-base-breaks-move-and-discard | 3, 4 | 4.2 (F-230); M2-D12 | MAJOR | A move keeps one base and is written with discards of its base's other group members; a discard of a group member is one discard per member. | applied, notes beside: 4.2, Group bases; 11.1 table; 11.6, Commit; 14, M2-D12 |
| M2R-4 | durability-usability/deleting-every-copy-voids-node | 3, 4 | 3.3 step 5; 4.2; 1.4 | MAJOR | A batch of discards that names every kept head is written as one delete naming every head, so deleting a file and its copy deletes it. | applied, notes beside: 4.2, Group bases; 3.3 step 5, second paragraph; 1.4, M3 bullet; 11.1 table; 11.6, Tree; 11.6, Commit; 14, M2-D54 |
| M2R-5 | integration-security/accept-with-old-credential-revives-retired-key | 6 | 7.7 step 1; 13.1 item 7 | MAJOR | Accepting with a damaged `anchors` refuses (ErrStaleKey) an unlocker that opens only keys older than a `keyfiles` copy. | applied, notes beside: 7.7 step 1; 7.7, damaged-state table; 13.1 item 7; 11.6, Accepting the folder; 14, M2-D43; 14, M2-D68 |
| M2R-6 | integration-security/write-back-blocked-by-other-bytes-at-name | 6 | 7.7 step 2 | MAJOR | When junk holds the key file's name, write the exact bytes back under a misnamed `-restored-<k>` name read by content; new M2-D71. | applied, notes beside: 7.7 step 2; 7.7, PlanAcceptFolder; 11.6, Accepting the folder; 14, after M2-D70 (new entries) |
| M2R-7 | integration-security/claimed-id-set-aside-ignores-real-key-file (with durability-usability/arriving-key-file-set-aside-for-good) | 6 | 7.6 End; 7.7 step 3; 6.2 | MAJOR | A set-aside entry made for an absent or arriving trigger lapses when the file arrives whole; it is then judged as new. | applied, notes beside: 7.6, End; 7.7 step 3; 6.2 table; 11.1 table; 11.6, Key files and acceptance; 14, M2-D57 |
| M2R-8 | integration-security/walk-stops-at-vanished-merged-segment | 5 | 7.3 walk; 7.7 step 5 | MAJOR | A walk continues through segments recorded in `seen` or `refused` even when their files left; accepting keeps "gone" chain entries. | applied, notes beside: 7.3, walk step 3; 7.7 step 5; 6.2 table; 11.1 table; 11.6, Key files and acceptance |
| M2R-9 | failure-migration/accept-result-from-rebuildable-tree | 7, 8 | 7.7 AcceptResult; 6.2; 6.3 | MAJOR | Take dropped versions from per-segment facts files, not the tree; store the AcceptResult list durably before the seen reset. | applied, notes beside: 7.7, AcceptResult; 7.7 step 4; 6.2 table; 6.3, Accepting the folder; 5.1, after the API; 1.4, M3 bullet; 11.6, Accepting the folder; 14, M2-D47 |
| M2R-10 | failure-migration/failed-batch-leaves-packs-unbounded (with durability-usability/provider-full-retry-eats-freed-space) | 7 | 4.3 step 6; 4.4; 4.9; M2-D46 | MAJOR | Check `Op.Stable` before each pack; let a retry in the same session (1 hour) reuse a failed attempt's packs, checked by F-096. | applied, notes beside: 4.4, Stable across the read; 4.3 step 6; 4.1, after the API; 4.4, placement item 1; 4.9, crash table; 4.2, Refusals (provider full); 11.6, Batches and files; 1.4, M8 bullet; 14, M2-D46; 14, M2-D67 |
| M2R-11 | cost-honesty/tree-memory-total-understated | 9, 10 | 3.7; 3.3 step 10 | MAJOR | Correct the version count and the total (about 86 to 183 MiB), add the missing items, set M2's share (about 98 MiB), keep non-head rows on disk from slice 2, measure in slice 2. | applied, notes beside: 3.7, Versions; 3.7, Total; 3.3 step 10, whole snapshot; 3.4, Canonical; 9.5, How; 12, slice 2; 13.1 item 10 |
| M2R-12 | cost-honesty/own-record-shard-rewritten-per-commit | 9 | 6.1; 6.2 own; M2-D21 | MAJOR | Move per-record facts to a write-once facts file per segment; own shards hold 256 per-segment lines. | applied, notes beside: 6.2 table; 6.1, Sharding; 4.9 step 2; 6.3, Commit; 14, M2-D21; 14, M2-D60 |
| M2R-13 | recheck/new-1 (with recheck/item-2, recheck/item-6) | re-check | 5.3 step 5; 7.3; 7.5 | MAJOR | A merged segment that judging again finds waiting leaves the tree like a refused one, keeps its facts, and merges again if accepted. | applied, notes beside: 5.3 step 5; 7.5, Reversal; 7.3, Judged again; 3.1, inputs; 11.1 table; 11.6, Key files and acceptance |
| M2R-14 | recheck/new-2 (with recheck/item-1) | re-check | 7.6 Effect | MAJOR | During the hold, a `cutoff` block first recorded then does not count; retired-key segments only it would accept are held. | applied, notes beside: 7.6, Effect; 6.2 table; 11.1 table; 11.6, Key files and acceptance; 13.1 item 3 |
| M2R-15 | purpose-focus/slice4-rules-need-later-slices (with cost-honesty/slices-claim-rules-before-hold) | 2 | 12 slices 4, 6, 7 | MINOR | Move Commit-refusal halves to slice 5 and hold halves to slice 6; keep rules-later lines until a rule is complete; name the slices for F-189's record maximum and TestLostStateRejoin. | applied, notes beside: 12, slice 4; 12, slice 6; 12, slice 7 |
| M2R-16 | purpose-focus/owner-questions-lack-no-consequence | 1 | 13.2 Q3; 12 | MINOR | Say in Q3 what section 7 changes (M2-D24, M2-D28), and in section 12 which slices wait for which answer. | applied, notes beside: 13.2, after question 4; 12, opening paragraph |
| M2R-17 | purpose-focus/readrefused-lacks-chunk-locations (with recheck/item-4, recheck/new-5) | 2 | 5.7; 7.5; 5.4.1 | MINOR | ReadRefused reads the chunk list and inline table from the refused segment while present, and answers "gone" after. | applied, notes beside: 5.7, Refused content; 7.5, Kept; 5.4.1 table |
| M2R-18 | purpose-focus/refused-line-never-clears | 1 | 7.5 warn-only line | MINOR | Clear a refused segment's line once a merged segment of the same tag chains to it by previous hash. | applied, notes beside: 7.5, The warn-only line |
| M2R-19 | purpose-focus/sc17-changed-segment-grace | 1 | 5.6; 11.2; M2-D18 | MINOR | Add SC-17 to 11.2's reworded rows with a 23- and 24-hour test; put the 24-hour grace to the owner (new question 5). | applied, notes beside: 11.2, rewording paragraph; 5.6, present but not delivered; 13.2, after question 4; 14, M2-D18 |
| M2R-20 | purpose-focus/segment-budget-handoff-untracked | 1 | 9.3; 1.4; M2-D14 | MINOR | Decide "needed" from 9.2's curve; hand the window and SC-44's budget half to M3; run the budget check through M3's planner. | applied, notes beside: 9.3, Missed by construction; 1.4, M3 bullet; 14, M2-D14 |
| M2R-21 | durability-usability/arriving-key-file-asks-for-password | 4 | 7.7 Unlock; 5.8 | MINOR | A hold whose triggers are all still arriving has its own reason and asks no password; Unlock returns wire.Waiting then. | applied, notes beside: 7.7, Unlock; 5.8 table |
| M2R-22 | durability-usability/void-revives-settled-discards | 4 | 3.3 step 5; 4.2 | MINOR | F-230 also adds discarded heads to new puts' and deletes' bases, so a void revives only heads discarded since the last edit. | applied, notes beside: 3.3 step 5, first paragraph; 4.2, Group bases |
| M2R-23 | durability-usability/unseen-own-segment-duplicates-new-files (with failure-migration/putnew-error-after-rename-reuses-sequence) | 3, 4 | 4.9 step 3; 13.1 item 5 | MINOR | After a PutNew error keep the record pending and look for the segment before the next commit; correct the "no conflict appears" claim. | applied, notes beside: 4.9 step 3; 4.9, paragraph after the crash table; 13.1 item 5 |
| M2R-24 | durability-usability/refused-base-residual-missing-and-understated | 3, 4 | 3.5; 13.1 | MINOR | Say it shows a false conflict copy, not an incomplete view, and add the residual to 13.1. | applied, notes beside: 3.5, last paragraph; 13.1, new items after item 12 |
| M2R-25 | durability-usability/two-copies-load-rule-incomplete (with purpose-focus/two-state-copies-unneeded, failure-migration/missing-anchors-reset-in-silence) | 3 | 6.1; 6.2 anchors | MINOR | When both copies decode, `<name>` wins; a durable file known to have been written that is missing in both copies counts as damaged. | applied, notes beside: 6.1, Two copies; 6.1, after the state API; 6.2 table; 14, M2-D56 |
| M2R-26 | durability-usability/vault-id-check-cannot-fire | 3, 4 | 5.6 vault id; 7.7 | MINOR | Judge "another vault" by unverified header vault ids; PlanAcceptFolder refuses then. | applied, notes beside: 5.6, The vault id; 7.7, PlanAcceptFolder |
| M2R-27 | durability-usability/placeholder-claim-ignores-decision-24 (with failure-migration/sentinel-placeholders-depend-on-decision-24) | 3, 4 | 5.6; M2-D18; 10 | MINOR | Make M2-D18 conditional on specification decision 24, list it in section 10, and state the risk in 13.1. | applied, notes beside: 5.6, present but not delivered; 10.2, end of section 10; 13.1, new items after item 12; 14, M2-D18 |
| M2R-28 | durability-usability/losing-folder-move-is-silent | 4 | 3.3 step 6; 5.8; M2-D6 | MINOR | Say how a folder's losing heads end, and give Status a warn-only fact for them. | applied, notes beside: 3.3 step 6, folder bullet; 5.8 table; 1.4, M3 bullet; 14, M2-D6 |
| M2R-29 | durability-usability/new-folder-and-contents-need-several-commits | 4 | 4.1; 4.6 | MINOR | Let an op name a parent created earlier in the same batch, or let the caller draw node ids. | applied, notes beside: 4.1, after the API; 4.6, Floor |
| M2R-30 | integration-security/r7-18-waiting-held-by-silent-key-file (with recheck/new-3) | 6 | 7.3 Waiting; 5.8 | MINOR | Give R7-18's waiting a first-seen time and a Status fact, reported after 24 hours with accept-folder as the next step. | applied, notes beside: 5.8 table; 7.3, Waiting |
| M2R-31 | integration-security/layout-refusal-on-stray-case-variant | 6 | 5.2 step 1; 10.1 | MINOR | ErrLayout only when the exact folder is absent and a variant or link stands in its place; test both `keys/` and `Keys/`. | applied, notes beside: 5.2 step 1; 10.1, store.Folder paragraph |
| M2R-32 | integration-security/current-key-holder-permanent-read-only | 6 | 7.1; 1.4; 13.2 Q3 | MINOR | Add the third gap (permanent read-only by a current-key holder) to 7.1, M7's list and owner question 3. | applied, notes beside: 7.1, What remains for M7; 1.4, M7 bullet; 13.2, after question 4 |
| M2R-33 | integration-security/open-fallback-older-vault-for-undelivered-key-file | 5 | 5.2 step 4 | MINOR | A copy used for a key file listed but not delivered opens as waiting for 24 hours, not at once as an older vault. | applied, notes beside: 5.2 step 4, first bullet |
| M2R-34 | integration-security/no-enumeration-of-own-refused-records | 5 | 5.1; 1.4 | MINOR | Add `Snapshot.RefusedOwn` and a Version field to RefusedVersion; name it as an M3 seam. | applied, notes beside: 5.1, after the API; 1.4, M3 bullet |
| M2R-35 | integration-security/write-back-contradicts-f054-f156 | 5 | 11.1 | MINOR | Add notes beside F-054 and F-156: a written-back key file is not a new key file and is not sealed again. | applied, notes beside: 11.1, first paragraph |
| M2R-36 | failure-migration/hold-trigger-recorded-while-arriving-never-ends | 7 | 7.6 End | MINOR | A trigger recorded while arriving ends once, read whole, it would not start the hold. | applied, notes beside: 7.6, End |
| M2R-37 | failure-migration/f211-independent-tree-check-undefined-and-thin | 8 | 11.1 (F-211); 3.3 step 9 | MINOR | Define the collision key in the specification's words; add a vault vector with collisions, a discard, a kept folder and a cycle. | applied, notes beside: 11.1, F-211 paragraph |
| M2R-38 | cost-honesty/memory-benchmark-threshold-not-m2-share | 9, 10 | 9.5; 3.7; 15 | MINOR | Fail the memory benchmark above M2's share, not 150 MiB; say M2 settles only its share. | applied, notes beside: 9.5, Budget; 3.7, Total; 15, Not checked |
| M2R-39 | cost-honesty/cache-write-volume-unstated | 9 | 6.1; 6.2 tree.cache | MINOR | State the cache's size and write volume [judgement]; write it at Close and at most hourly. | applied, notes beside: 6.1, Writes; 6.2 table |
| M2R-40 | cost-honesty/nightly-ci-cannot-hold-m2 | 9 | 9.6; 11.5 | MINOR | Estimate run times; give benchmarks their own nightly jobs and split the nightly fuzz run to fit its timeouts. | applied, notes beside: 9.6, first bullet; 11.5, first paragraph |
| M2R-41 | cost-honesty/large-file-gate-hold-unmeasured (with failure-migration/large-file-gate-hold-unmeasured) | 9, 10 | 4.3; 4.4; 9.4; M2-D61 | MINOR | Measure the gate hold for large files; say files of about 4 to 16 GiB that fit are read twice. | applied, notes beside: 4.3, last paragraph; 9.4; 4.4, record cap; 14, M2-D61 |
| M2R-42 | cost-honesty/departures-missing-from-section-14 (with purpose-focus/invariant-1-exemptions-unlisted, recheck/new-7) | 10 | 8.4; 7.5; 14 | MINOR | Add M2-D72 (invariant (1)'s M2 form) and M2-D73 (the refused line's persistence), with proposed notes. | applied, notes beside: 14, after M2-D70 (new entries); 14, M2-D39 |
| M2R-43 | cost-honesty/spec-change-list-omits-notes | 10 | 11.1 | MINOR | The specification change writes the notes beside F-008, F-036 and specification section 11, and every note section 14 proposes. | applied, notes beside: 11.1, first paragraph |
| M2R-44 | cost-honesty/sc15-built-sc16-partial-overclaim | 10 | 11.2 | MINOR | Mark SC-15 partial; TestLostStateRejoin cites proposed F-228 instead of SC-16. | applied, notes beside: 11.2 table; 14, M2-D41 |
| M2R-45 | recheck/new-4 (with recheck/item-3, integration-security/refused-segment-masks-withholding) | re-check | 5.6 Withholding; M2-D33 | MINOR | A refused segment counts as delivered for withholding only when merged here before, or chained to by a merged segment. | applied, notes beside: 5.6, Withholding; 14, M2-D33 |
| M2R-46 | purpose-focus/benchmark-limits-and-macos-job | 1, 2 | 9.2; 9.6; M2-D48 | NOTE | Write each CI limit as a number beside its budget; justify the macOS nightly job only by what M2 claims. | review only |
| M2R-47 | purpose-focus/open-spec-decisions-incomplete | 1 | M2-D1; 11.1 | NOTE | List every open decision the merge rests on (at least 6 and 13), or say why only four need acceptance. | applied, notes beside: 14, M2-D1 |
| M2R-48 | durability-usability/dropped-middle-version-revives-ancestor | 4 | 7.7 step 5; 3.3 steps 2, 4 | NOTE | State in 7.7 and 13.1 that dropping a mid-chain version can bring an older one back as a conflict copy; list such nodes in the plan. | review only |
| M2R-49 | durability-usability/kept-folder-takes-name-from-new-folder | 4 | 3.3 steps 7, 9; 13.2 Q2 | NOTE | Add to owner question 2: the folder that comes back keeps its name, and a new folder of that name gets a suffix. | applied, notes beside: 13.2, after question 4 |
| M2R-50 | durability-usability/recovered-has-no-parent-id | 4 | 3.2; 1.4 | NOTE | Add a seam to 1.4: what M3 commits for a file created in, moved into, or a rename of `Recovered`. | review only |
| M2R-51 | integration-security/key-file-name-parser-not-in-format | 5 | 2.1 | NOTE | Export a key-file name parser and path builder from `format` in slice 1, and have `store`'s inspection use them. | review only |
| M2R-52 | integration-security/f-070-cited-for-history | 5 | 7.2 | NOTE | Cite F-168 and design 8.5, not F-070, and mark "always superseded" [judgement]. | applied, notes beside: 7.2, A current key is never retired |
| M2R-53 | failure-migration/cache-code-version-not-a-rebuild-trigger | 8 | 6.2 | NOTE | Add the tree's code version to the rebuild list and define it, for example pinned by a golden test. | applied, notes beside: 6.2, The cache at Open |
| M2R-54 | failure-migration/m8-seams-understated | 8 | 1.4 M8 | NOTE | List as M8 seams: the walk, Descends, MaxRaiseLevel, the withholding check and segments holding 0x03 chunks. | review only |
| M2R-55 | failure-migration/state-write-failure-has-no-status | 7 | 6.3; 5.8 | NOTE | Add a Status fact with the time and class of the last failed state write. | review only |
| M2R-56 | cost-honesty/no-size-or-effort-estimate | 9 | 12 | NOTE | Give each slice a [judgement] size; compare the total with design 12's L and goal G7; put any overrun to the owner. | review only |
| M2R-57 | cost-honesty/measurements-not-reproducible | 10 | 9.1; 15 | NOTE | Name each measurement's command and runs, or mark them provisional; label a reader's figures as not re-run and list them as not checked. | review only |
| M2R-58 | cost-honesty/per-commit-flushes-unmeasured | 9 | 4.9; 9.4 | NOTE | State the flushes per commit; add a one-file commit case to BenchmarkSmallFileCommit. | review only |
| M2R-59 | cost-honesty/departure-quotes-not-exact | 10 | M2-D44; M2-D16; 4.8 | NOTE | Quote design 6.6 with its [judgement] label and F-102 in its own words. | applied, notes beside: 4.8, Why any sequence number; 14, M2-D16; 14, M2-D44 |
| M2R-60 | recheck/new-6 | re-check | 7.3; M2-D27 | NOTE | Record as a residual in M2-D27 and 13.1 the reversal churn during a key fork when a segment arrives before its key file. | review only |
| M2R-61 | recheck/new-8 | re-check | 7.3 step 2 | NOTE | Name where an inconsistent run is reported: 5.8's Waiting and doctor's list. | review only |

**Choices made where a condition offered more than one way** [judgement, the synthesis agent's]: M2R-1 keeps F-096 and F-114 as written, the rescue pass's choice, so no owner question is needed. M2R-17 reads a refused put from the refused segment itself rather than keeping full chunk locations in state. M2R-22 has F-230 add discarded heads to new bases rather than narrowing the void rule. M2R-28 has each new folder version end the folder's other heads, the engine doing it, as M2R-3 does for groups. M2R-44 has `TestLostStateRejoin` cite proposed F-228. M2R-15 puts F-189's record-level maximum and `TestLostStateRejoin` in slice 5. M2R-19 puts the grace to the owner, with a recommendation, rather than dropping it. M2R-25 uses the finder's manifest of durable files written so far: the skeptic's shorter wording ("missing while other durable files exist counts as damaged") would have stopped every vault on a file not written yet, such as an unused shard or `accepted`. The new decisions are numbered M2-D71 (the write-back under another name, M2R-6), M2-D72 and M2-D73 (M2R-42); two finders had proposed M2-D71 for other entries.

**Not applied:** none. No condition contradicted another once the choices above were made.

### Duplicates merged

| Duplicate | Merged into |
|---|---|
| purpose-focus/two-state-copies-unneeded | M2R-25 (only its load-rule gap survived; dropping the second copy was refused as a preference against M2-D56) |
| purpose-focus/invariant-1-exemptions-unlisted | M2R-42 |
| durability-usability/provider-full-retry-eats-freed-space | M2R-10 |
| durability-usability/arriving-key-file-set-aside-for-good | M2R-7 |
| integration-security/dedup-window-heal-never-triggered | M2R-1 |
| integration-security/refused-segment-masks-withholding | M2R-45 |
| failure-migration/putnew-error-after-rename-reuses-sequence | M2R-23 |
| failure-migration/missing-anchors-reset-in-silence | M2R-25 |
| failure-migration/sentinel-placeholders-depend-on-decision-24 | M2R-27 |
| failure-migration/large-file-gate-hold-unmeasured | M2R-41 |
| cost-honesty/slices-claim-rules-before-hold | M2R-15 |
| recheck/item-1 | M2R-14 |
| recheck/item-2 | M2R-13 |
| recheck/item-3 | M2R-45 |
| recheck/item-4 | M2R-17 |
| recheck/item-6 | M2R-13 (its other gaps are M2R-30 and M2R-60) |
| recheck/new-3 | M2R-30 |
| recheck/new-5 | M2R-17 |
| recheck/new-7 | M2R-42 |

## Re-check of the 2026-12-08 corrections, reader side

| Item | Status | M2 section |
|---|---|---|
| 8.5, where the cutoff lives: the new key file's `cutoff` block; no `rekey` record | APPLIED | 7.2 |
| 8.5, what it lists: retired key ids and one entry per run | APPLIED | 7.3 |
| 8.5, every key in an authenticated file's `history` is retired (fail closed) | APPLIED | 7.2 (M2-D24) |
| 8.5, a retired-key segment is accepted only through a run, within its count | APPLIED | 7.3 |
| 8.5 and R7-3: below a missing predecessor the run waits, reported after 24 hours | APPLIED | 7.3, 7.4 |
| 8.5 "Hold" and RC-4: no newly arrived current-key segment merges | PARTIAL: retired-key segments are not held, so a block planted after the replacement lets a thief's change in (M2R-14) | 7.6 |
| R7-10 and the 7.5 note: the hold ends at unlock or set-aside (SC-35) | APPLIED | 7.6, 7.7 |
| R7-4: `keys/` before any segment in each refresh | APPLIED | 5.3 step 1 |
| 7.5 note: "Locked: new vault key" and the hold go together | APPLIED | 7.1 |
| R7-1: the SHA-256 of every own segment is kept | APPLIED | 4.9 step 2, 6.2 |
| R7-1: a refused segment that only carries this device's tag is anyone's | APPLIED | 4.8, 7.5 |
| 8.5 "The other order": a merged segment that later fails the filter is taken out | PARTIAL: a merged segment judged again as waiting was undefined (M2R-13) | 5.3 step 5, 7.5 |
| R7-8: "M matches Q" by content under Q's key | APPLIED | 7.5, 5.1 (M2-D29) |
| R7-21: refused segments are inert | PARTIAL: the withholding check counted them as delivered (M2R-45) | 7.5, 5.6 |
| R7-14: `doctor` can write out any refused segment's files | PARTIAL: `ReadRefused` had no usable chunk list (M2R-17) | 7.5, 5.1, 5.7 |
| R7-15: the refused-changes facts | APPLIED | 5.8, 7.5 |
| a refused segment is never deleted; its disappearance changes nothing | APPLIED | 7.5, 5.6 |
| R7-5: retirement survives accepting the folder | APPLIED | 7.2, 7.7 step 6 |
| R7-6: only the newest key's files' blocks count | APPLIED | 7.2 |
| R7-6, the older gap: a high-`fileGen` old-key file must not stop Locked for a newer key | PARTIAL by the re-check; the skeptic refuted the gap (see Refuted) | 7.1 |
| 8.5: no number is recorded from a key file not authenticated | APPLIED | 7.1 |
| R7-16: a refused base counts as its nearest accepted ancestor | APPLIED | 3.3 step 2 |
| R7-18: unreadable current-generation key files make retired-key segments wait | PARTIAL: narrowed by M2-D27, no Status fact, merged-then-waiting undefined (M2R-13, M2R-30, M2R-60) | 7.3 (M2-D27) |
| R7-18, second sentence: the fork resolver chains the loser at once | NOT_READER_SIDE (M7) | 7.8 |
| R7-7: a chaining file's own block counts | APPLIED | 7.3 |
| R7-2: both branches of a forked tag stay accepted | APPLIED | 7.3 |
| R7-22: refused facts recorded | APPLIED | 7.5, 6.2 (M2-D29) |
| R7-12: own refused `delete`, `discard`, `raise-min-writer` bytes kept | APPLIED | 7.5, 4.9 |
| R7-13: "sealed by this device" for row 17 | APPLIED | 4.9 crash table |
| R7-23: a stale writer's old-key segment is refused after unlock unless a cutoff accepts it | APPLIED | 7.3, 7.6 |
| R7-34: invariant (1) exempts refused versions; own ones come back | APPLIED (M2's weaker form is now M2-D72, M2R-42) | 8.4 |
| RC-2: once the recovery key authenticates a below-floor file, the recording rule applies | APPLIED | 7.1 |
| RC-4: the weaker-settings Locked state offers the recovery key and holds merging | APPLIED | 7.1, 7.6 |
| R7-26: M2 takes the filter, refused set, waiting runs, hold and SC-35's ending | APPLIED | 1.1 |
| R7-9, R7-11, R7-19, R7-28 | NOT_READER_SIDE (M3's plan rows) | 1.4 |
| 6.3 note (`cutoff` in the required list; copied forward) and R7-20 | NOT_READER_SIDE (format, M1; writer, M7) | 7.8 |
| R7-3's exit; R7-14, R7-17, R7-29 (J7 text); R7-27; R7-30; R7-31, R7-32, R7-35, R7-36 | NOT_READER_SIDE (M7, M4, documentation; R7-30 is owner question 3) | 7.8, 13.2 |
| R7-33: pruning keeps chains checkable | NOT_READER_SIDE (M8) | 1.4 |
| R7-24, R7-25; RC-1, RC-3, RC-5 to RC-8 | NOT_READER_SIDE (Gate 0, M1, CI, provenance) | none |

The re-check's new problems: 1 (merged then waiting, MAJOR) is M2R-13; 2 (a block planted during the hold, MAJOR) is M2R-14; 3 (no Status fact for R7-18) joined M2R-30; 4 (refused segments and withholding) is M2R-45; 5 (no chunk list for own refused puts) joined M2R-17; 6 (fork churn, NOTE) is M2R-60; 7 (the refused line missing from section 14) joined M2R-42, raised to MINOR; 8 (inconsistent runs reported nowhere, NOTE) is M2R-61. With this, the reader-side part of the owed re-check of design section 12's Gate 0 has run; the writer side stays owed to M7's design.

## Refuted

| Finding | Lens | Filed | Skeptic's reason |
|---|---|---|---|
| purpose-focus/slices-2-and-4-too-large | 2 | MINOR | How large a pull request may be is a preference; no rule caps it and no failure was shown. The missing size estimate is M2R-56. |
| purpose-focus/create-pulled-from-m4-decision-11 | 1, 2 | MINOR | Every key file already must hold one recovery slot, and design 8.1 already asks for the read-back; building the calls early is a listed departure with no failure shown. |
| purpose-focus/owed-recheck-not-performed | 1 | NOTE | The premise is false: this check includes a re-check of the 2026-12-08 notes themselves. |
| durability-usability/accept-plan-hides-what-is-dropped | 4 | MINOR | The plan shows what design 7.5 asks for; listing files before the typed phrase is an M4 preference. |
| durability-usability/recovery-key-shown-before-empty-check | 4 | MINOR | Setup is M4's, which can list `keys/` first; `Create` still refuses a folder that is not empty. |
| integration-security/set-aside-files-fill-unlock-caps | 6 | MINOR | F-077 sets the order and already states this residual; the recovery key still works. |
| failure-migration/floor-rule-vs-golden-segment-times | 8 | NOTE | The floor is measured on the writer's monotonic clock, not on segment times, and 11.1 does not add it to the decoder's checks. |
| recheck/item-5 (R7-6, the older gap) | re-check | MINOR | No failure shown: the key-generation rule (M2-D23) and the superseded-entry rule (M2-D22) keep Locked working; the rest is M7's. |

## Rescue outcomes

| Condition | Outcome | What changed | What remains |
|---|---|---|---|
| M2R-1 | DISSOLVED_BY | The 10-minute trust is withdrawn; every commit checks F-096 and F-114 for each pack or segment it reuses. | Cost only: a reused pack is read whole once per commit; 9.4 measures it, and a range-read check can go to the owner later. |
| M2R-2 | DISSOLVED_BY | The kept-for-children walk starts from every kept group's representative; conflict copies are placed by step 8's cases. | A deleted folder can come back only to hold a conflict copy, as for a new file. |
| M2R-3 | DISSOLVED_BY | A move keeps one base and discards its group's other members; a discard of a group member covers every member. | The other member stays a discarded head; a later void shows it again, with no loss. |
| M2R-4 | DISSOLVED_BY | A batch of discards naming every kept head becomes one delete naming every head. | Two devices that each delete a different copy unseen still make the node void; both copies come back. |
| M2R-5 | DISSOLVED_BY | Accepting with a damaged `anchors` refuses an unlocker older than a `keyfiles` copy. | With both `anchors` and `keyfiles` lost, an old credential can still revive the old key; stated in 13.1. |
| M2R-6 | DISSOLVED_BY | The write-back falls back to a misnamed `-restored-<k>` name read by content; new M2-D71. | The junk stays at the correct name; M4 needs `doctor` text for it. |
| M2R-7 | DISSOLVED_BY | Set-aside entries for absent triggers lapse when the file arrives whole. | Until it arrives, the device behaves as before the replacement; reversal and row 24 repair it, with no loss. |
| M2R-8 | DISSOLVED_BY | Walks continue through recorded chain fields; accepting keeps "gone" entries. | A device that never read the vanished segment still sees R7-3's gap. |
| M2R-9 | DISSOLVED_BY | Per-segment facts files; the AcceptResult list is stored as `accepted` before the seen reset. | A damaged one-copy facts file of a vanished segment loses its version ids; `doctor` names the segment. |
| M2R-10 | DISSOLVED_BY | `Stable` before each pack; a retry within the session reuses a failed attempt's packs, checked by F-096. | Changed chunks and up to one pack per failed attempt are wasted; a crash between attempts wastes one attempt. |
| M2R-11 | PARTIAL | Corrected count and total; M2's share stated; non-head history kept on disk from slice 2; the memory benchmark joins slice 2's exit. | The estimate (about 98 to 137 MiB) can still pass M2's share; only the measurement settles it, and the layout needs a short review before slice 2. |
| M2R-12 | DISSOLVED_BY | Write-once facts files; own shards of 256 per-segment lines. | One more state file per segment, sharded 256 ways. |
| M2R-13 | DISSOLVED_BY | A merged segment judged again as waiting leaves the tree like a refused one and comes back if accepted. | During a real key fork a legitimate segment can leave the view until it resolves, with no loss. |
| M2R-14 | DISSOLVED_BY | A `cutoff` block first recorded during the hold does not count until it ends. | A legitimate block arriving during a hold waits; a block planted before the replacement stays M7's gap. |

## What was not checked

- Nothing was run. Every failure sequence in the findings was reasoned from the texts by the agent that filed it; none was reproduced, and no M2 code exists to test.
- The synthesis agent did not re-derive the findings, the skeptic's verdicts or the rescue changes. It read the M2 design in full, addendum 4 part B of the pre-code review, and `CONTRIBUTING.md`, and placed each note beside the text named; it did not itself read the main design, the specification or the scenario catalogue. The counts, severities and verdicts are the agents'.
- Every [recall] fact, in particular how OneDrive and iCloud placeholders list to Go (decision 24), and every [judgement] estimate, the memory and write-volume figures above all.
- The M3 and M4 designs do not exist yet, so what M3 and M4 must do with the seams named here is inferred from the main design's plan rows.

## Sources reached

- The structured results of every pass, as the workflow handed them to the synthesis agent: the 88 findings with each finder's account of what it read and checked, the re-check's 39 items and 8 new problems, the skeptic's 88 verdicts and the rescue pass's 14 outcomes. The finders report reading the M2 design in full and the parts of the main design, the specification, the scenario catalogue, the pre-code review, the M1 adversarial record, the `ci/` lists and the M1 code that their lenses touched; the re-check agent reports reading every 2026-12-08 note of the main design and addendum 4 part B.
- `docs/design-m2-tree-and-commit.md` in full, at the reviewed hash; addendum 4 part B of `docs/review-alpha-architecture-predesign.md`; the review-gate and dated-note sections of `CONTRIBUTING.md`; `CLAUDE.md`.
- **Not reached by the synthesis agent:** the finders' full working notes beyond their summaries, and the main design, specification and scenario catalogue themselves.

## Counters

- **Register:** findings (the agents'), and a report (this synthesis).
- **Borrowed lines:** the notes' corrections follow the rescue pass's and the skeptic's wording, shortened and put in plain words; table cells are shortened from the agents' text; quotations of the design are verbatim.
- **Drift:** the choices listed under "Conditions", where a condition offered options; M2R-25 was applied with the finder's manifest instead of the skeptic's shorter rule, which would have contradicted files not yet written; the new decisions were renumbered M2-D71 to M2-D73 to avoid a clash.
- **Touched:** this file (new) and `docs/design-m2-tree-and-commit.md` (dated notes only; its word diff shows no removed words). Nothing else.
- **Persona:** none.
- **Sources reached:** as listed above.
