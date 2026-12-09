# Provenance of code copied from the predecessor

CloudCrypt reuses a small amount of code from its private predecessor (design section 9, "Worth carrying over"). The predecessor is not published. Copying its code here publishes that code under this repository's license, the Mozilla Public License 2.0, which only its rights holder can allow (design section 9, the porting rule and the notes beside it, conditions D3, D7 and D11).

## Permission

- **2026-12-08, the owner, verbatim:** "yes you can copy code from the old project".
- **Rights:** on 2026-11-14 and 2026-11-15 the owner confirmed that DiMarco Technology Solutions Inc developed and owns that code and that the owner can relicense it. The design records those statements, paraphrased, beside section 9's porting rule; they were not otherwise checked. The predecessor's license file names a second company, which this record does not name; the owner confirmed, as that company's chief executive, that the code can be relicensed for it too (the same note in the design).
- **Reading** [judgement, by the main Claude session]: this repository has carried the MPL 2.0 since its first commit, so the permission to copy code here is read as permission to publish it under the MPL 2.0. The owner has not ruled on the license separately (design, the D11 note). If the owner rules otherwise, the copied files follow that ruling.

## How a file is copied

1. The bytes are taken from the predecessor's files as they stood at one commit. That commit's identifier is withheld at the owner's request, as elsewhere in this repository. The SHA-256 below is of the exact bytes copied, before any change, so anyone holding the predecessor can check it.
2. Before its commit, each copied file is scrubbed (condition D7): the predecessor's product and service names are replaced, no password may travel in an environment variable, every process start goes through `internal/platform/spawn`, and the file and its tests are searched for the predecessor's names, hosts and test data. References to the predecessor's private design and review documents are removed from comments.
3. Each copied file then starts with the license's Exhibit A notice and the line `Copyright 2026 DiMarco Technology Solutions Inc`, like every file here.
4. The table below gains one row per file, and the identifier of the commit that brought the file in is added in a following commit, so the record survives a rewrite of history.

## Files

| Predecessor path | SHA-256 of the copied bytes | Copied on | Now at | Commit |
|---|---|---|---|---|
| `internal/vault/portable.go` | `2e6c24902ed604a053c82a062e7d976e1a22b2398fd113149717737a031e326c` | 2026-12-08 | `internal/names/portable.go` | `135f663ef2fb` |
| `internal/vault/portable_test.go` | `a0a26348b7c04d9f7cc51e9f0bd3d9945cb51e49f5bab43a1880c3153fac5fea` | 2026-12-08 | `internal/names/portable_test.go` | `135f663ef2fb` |
| `internal/vault/rename.go` | `7a9863591cec8a204a58c8342a9d2ef020f03ed11d878f07d1c7bdde9754a802` | 2026-12-08 | `internal/platform/rename.go` | `135f663ef2fb` |
| `internal/vault/rename_other.go` | `cfef94048ad3e1d3f6cd4f870a534a2feca1155750fedb719c631d6e49fb678c` | 2026-12-08 | `internal/platform/rename_other.go` | `135f663ef2fb` |
| `internal/vault/rename_windows.go` | `6f1b15df3623971f5e5a34d38d65636373bfea69bf160a512921c841fc266a31` | 2026-12-08 | `internal/platform/rename_windows.go` | `135f663ef2fb` |
| `internal/vault/fsync_unix.go` | `44e6f5217e2a080d2361c97f9a35243d4fef07526cc83b62d5b15d57ddd0e844` | 2026-12-08 | `internal/platform/fsync_unix.go` | `135f663ef2fb` |
| `internal/vault/fsync_windows.go` | `6e3f9d6919e43f0aa6a2b56ae66a19e2cc68b2717a75c914211e8b3aabd43c5c` | 2026-12-08 | `internal/platform/fsync_windows.go` | `135f663ef2fb` |
| `internal/vault/vault.go, lines 1469 to 1510 (atomicWriteFile)` | `358c94f749f642a5008a02b80cc7e1028620c6b0b84a33cb7f5ea72ea89cbb93` | 2026-12-08 | `internal/platform/atomic.go (WriteFileAtomic)` | `135f663ef2fb` |
| `internal/vault/durable_test.go, lines 1 to 101` | `2fefee8f207a3b2c2ce4d402e5bd1e8600e777541e6ed69cefdd357f635424cf` | 2026-12-08 | `internal/platform/rename_test.go` | `135f663ef2fb` |
| `internal/vault/rename_windows_test.go` | `5c9c395a70f03340173823553065000a3fc03ff3c9e439e3e3942f507edb68e4` | 2026-12-08 | `internal/platform/rename_windows_test.go` | `135f663ef2fb` |
| `internal/vault/fsync_unix_test.go` | `847e6b8722ba5c4abfc09fff3392e573ef0e4553de3af365a62c0f312ede2d56` | 2026-12-08 | `internal/platform/fsync_unix_test.go (adapted)` | `135f663ef2fb` |
| `internal/vault/fsync_windows_test.go` | `f337270f8a0403ced5c612d87abfd9c923ba1e5016c348464b00afc82c705bfc` | 2026-12-08 | `internal/platform/fsync_windows_test.go` | `135f663ef2fb` |
| `internal/vault/fsync_downgrade_test.go` | `883af3049b1e582b7aa2e38e3c9997ae321fb8e1412e0c796a0577cac25f0379` | 2026-12-08 | `internal/platform/atomic_test.go (its first test)` | `135f663ef2fb` |
| `internal/vault/chunker.go` | `b997d6256a4da303a7cd36d2a3e4ee3e9b94f6fbbf678910fe9c967038e31af3` | 2026-12-08 | `internal/engine/chunker.go` | `80c28634fcc9` |
| `internal/vault/recovery_phrase.go` | `c0e4bd5b4c33c83397039682a33868f4b5a66bff628667db498cb72441a12532` | 2026-12-08 | `internal/format/recoverykey.go (the read-back and the constant-time comparison only)` | `80c28634fcc9` |
| `internal/vault/recovery_phrase_test.go` | `8e71bfc907cb06414083bea99010f6802528c0787c6947adf214ff2a141d4214` | 2026-12-08 | `internal/format/recoverykey_test.go (TestRecoveryKeyReadBack only)` | `80c28634fcc9` |

A SHA-256 for a line range is of those lines exactly as `sed -n 'FIRST,LASTp' FILE` prints them.

**Used as a source of rules only, no code copied:** `internal/vault/path.go` (SHA-256 `4d3dbe302ca199ed9ad46852121307ca643ae2efae2d9a0a71212ab2c02e0153`): its rejected path segments became `ValidSegment` in `internal/names/names.go`.

**What changed in the copies** (each is described in the file's own comments and the porting commit): the package name and exported names; references to the predecessor's private documents removed; this design's sections cited instead; in `internal/platform`, the flush of each newly created parent folder added (design 6.1) and a failed folder flush now reported unless the file system does not support it; in `internal/names`, the backslash and bytes that are not valid UTF-8 added to the Windows rules, COM0, LPT0 and the superscript-digit device names reserved, and the stored-name rule reduced to design 6.5's (valid Linux names are never refused). Tests that needed the predecessor's vault package were left out. In `internal/engine/chunker.go`: the default sizes are 256 KiB, 1 MiB and 4 MiB (design 6.4); the average must be a power of two instead of being rounded up; the largest chunk is the format's cap, `format.MaxChunkSize` (16 MiB), instead of 128 MiB; the JSON tags are removed and read errors are wrapped; its tests are new, and `TestChunkerGolden` pins values produced by running the predecessor's own file. In `internal/format/recoverykey.go`: only the read-back and the constant-time comparison are kept; the displayed form is replaced by the format specification's section 8, and characters are looked up in a fixed table.
