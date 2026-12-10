# Dependencies

What CloudCrypt builds on beyond the Go standard library, why, and how each piece could be replaced (design section 11.5). The test `TestArchDependenciesDoc` in `internal/archtest` reads the table below and fails when it disagrees with `go.mod`, so a module cannot be added, removed or moved to another version without a matching change to this file. It also fails on any `replace` or `exclude` directive in `go.mod`, which could swap a module's source or version without touching its `require` line, and `TestArchThirdPartyAllowlist` fails on any replacement recorded in `vendor/modules.txt`.

## Go modules

| Module | Version | Status | Packages used | Why | Exit plan |
|---|---|---|---|---|---|
| golang.org/x/crypto | v0.60.0 | required | argon2 and chacha20poly1305; blake2b, chacha20, internal/alias and internal/poly1305 come in as their imports | Argon2id for the password key and XChaCha20-Poly1305 for every seal (design 6.2, decision 3); the standard library has no public package for either | Argon2id: carry a copy of the Go project's own argon2 and blake2b code, with its vector tests, under its own license (decision 3, section 9); crypto code is not rewritten from scratch [judgement]. XChaCha20-Poly1305: no swap; leaving it is a format change under design 6.8, with a new format version, spec and test vectors (delta-check condition D4). D9 names the fallback cipher: AES-256-GCM from the standard library with a fresh random nonce per seal |
| golang.org/x/sys | v0.50.0 | required | unix (create-only rename on Linux and macOS) and windows (MoveFileEx, for the create-only rename and the write-through rename), imported by internal/store and internal/platform; cpu comes in through x/crypto | Design 11.5 allows it for the file lock, Windows calls and, later, file watchers. Since 2026-12-08 internal/store and internal/platform call it directly for the create-only and write-through renames (docs/format-spec.md section 10; decided by the main Claude session under decision 3, instead of copying the calls) | It also arrives with x/crypto. If it had to go, copy the few calls (renameat2, renamex_np, MoveFileEx) into internal/platform under the Go project's license [judgement] |
| golang.org/x/text | v0.44.0 | required | unicode/norm; transform comes in as its import | NFC normalisation of names; the standard library has no public package for it (decision 3) | Drop NFC and detect name collisions by simple case fold only (decision 3) |

Status words. "required": `go.mod` requires the module, and the test demands that this row's version equal `go.mod`'s. "required (indirect)": `go.mod` lists it only because a required module imports it. "allowed, not yet required": the owner allowed it (decision 3, accepted 2026-12-08) but nothing imports it yet, so it is in neither `go.mod` nor `vendor/`; `go mod vendor` copies only packages that the module imports [recall]. It arrives with `internal/names`, and that commit changes this row's version and status, `vendor/`, the checksums below and `THIRD_PARTY_NOTICES.md`.

Decision 3 allows exactly these three modules. Anything else needs an owner decision first (11.5).

## Module checksums

The lines of `go.sum`, copied so that a reader can compare them with Go's public checksum database (sum.golang.org) without building anything. Each `h1:` value is a hash over the module's files, and a `/go.mod` line covers its `go.mod` file alone [recall for both sentences]. `go.sum` is the authority: if this copy differs, the copy is stale.

```text
golang.org/x/crypto v0.60.0 h1:ZZMKc4TJTB73XU6H3cfAlI5bOWTnn47DUwAop52Vv/I=
golang.org/x/crypto v0.60.0/go.mod h1:NhOHI5RBk/SM9yMD4GtHS6kNo+dnvAWYDXffMinM6+U=
golang.org/x/sys v0.50.0 h1:dkKZEFTEKaLr1sjhs0WiKqoi8Jj5nHbS3Njmx1UoMJs=
golang.org/x/sys v0.50.0/go.mod h1:hNLxWAXmnKAxqDtdwIYC4bM9oQPEecfsnNMuSxOs3og=
golang.org/x/text v0.44.0 h1:YItdp/mQNGnsmrgpcdA5yQ3bnRxCfo/Tj/iByGW9GGo=
golang.org/x/text v0.44.0/go.mod h1:S4FR1waQ9LbjQTls97SyRjDaUUVkaM+cXwwuG/G+MwY=
```

The go command checks `vendor/modules.txt` against `go.mod`, but when it builds from `vendor/` it does not check the vendored files' bytes against these hashes [recall]. So the CI job on Linux with the newest Go has a step, "Check vendor/ against go.sum", that runs `go mod vendor` with `GOFLAGS=-mod=mod`, which fetches the modules through the module proxy and checks each against `go.sum` [recall], and then fails if `git status` shows any change to `vendor/`, `go.mod` or `go.sum`. The same check by hand, in a fresh clone: `GOFLAGS=-mod=mod go mod vendor`, then `git status`.

## Pinned GitHub actions

The workflow `.github/workflows/ci.yml` uses only these two actions, each pinned to a full commit id with its tag in a comment. Checked on 2026-12-08 with `git ls-remote`: each tag pointed at that commit.

| Action | Tag | Commit id | Settings |
|---|---|---|---|
| actions/checkout | v7.0.1 | 3d3c42e5aac5ba805825da76410c181273ba90b1 | persist-credentials: false |
| actions/setup-go | v7.1.0 | d8cbb8045d7f43706b9177cceb36c1f91a6644d5 | cache: false |

The workflow has a read-only token (`contents: read`) and no secrets, and it runs on GitHub's hosted runners `ubuntu-latest`, `macos-latest` and `windows-latest` (decision 8). A pin changes only together with this table.

## Go version policy

- `go.mod` says `go 1.26.0`, the design's `go 1.26`: the older of the two Go releases the Go project supports (design 11.5, which marks the support policy [recall], and decision 7). Needed features: `os.Root` and `crypto/hkdf`, both since Go 1.24 [recall].
- CI runs Go 1.26.x and 1.27.x on Linux, macOS and Windows. setup-go takes a matching patch release that is already on the runner image when there is one (the workflow leaves its `check-latest` input off), so CI can lag the newest patch by days [recall]. CI sets `GOTOOLCHAIN=local`, so the go command never downloads another toolchain, and `GOFLAGS=-mod=vendor`, so builds use only `vendor/`.
- Go supports each major release until two newer ones exist [recall], so support for 1.26 ends when Go 1.28 is released. Then, in one change, `go.mod` moves to 1.27.0 and CI to 1.27.x and 1.28.x.
- The cost: newer Go releases raise the oldest macOS and Windows versions they run on [recall].

## Maintainer and duties

The maintainer is the repository owner (alexdimarco on GitHub). The duties come from design 5.4 and 11.5 and delta-check condition D6:

- At every Go release and at least monthly, check the three vendored modules and each Go security release. A security release means a rebuild and a reinstall on every device (5.4).
- At each Go release, read the Go release page and move `go.mod` and the CI versions when the supported releases change (11.5), and refresh the pinned action commit ids and the runner labels (D6).
- Monthly, check that the nightly jobs ran (D6). The workflow runs nightly at 06:17 UTC: the full test matrix, the race detector's job, and one job "Nightly fuzz, shard N, 10 minutes per target" for each shard of the fuzz targets (11.2, [judgement] there; M2 design 9.6), which can also be started by hand from the Actions tab. GitHub turns off a public repository's scheduled workflows after 60 days without repository activity [recall], so a quiet month is a reason to look. The nightly benchmarks (11.4) get jobs of their own when they exist (M2 design 9.6).
- If a required operating-system job cannot run, merging waits. The must-run list is never waived (D6).

Not in CI yet, and each needs a change the design or the owner must make first:

- govulncheck, which the design's T4 row (section 4) names [recall in the design]. It is a program fetched from outside `vendor/`, so adding it to CI needs the owner's decision under the policy below. Until then the security-release check above is by hand.
- The end-to-end run of the built binary against temporary folders (11.5). It arrives with `cloudcrypt doctor` (M1 item 7).
- The nightly benchmark (11.4), as above.

The design has no dated note yet that defers these; one belongs beside section 9's table and 11.5 [judgement].

## Policy

- Standard library first.
- Only the modules in the table above, allowed by decision 3. Anything else needs an owner decision before it enters `go.mod`, recorded as a dated note in the design [judgement on the recording].
- Every module is pinned in `go.sum` and vendored, so a build downloads nothing.
- `go.mod` has no `replace` or `exclude` directive: no module is swapped for a fork, a local folder or another version. `TestArchDependenciesDoc` fails on one; adding one needs an owner decision and a change to that test.
- Every module has a row above with a reason and an exit plan. `TestArchDependenciesDoc` fails if `go.mod` changes without a matching row, and `internal/archtest/edges.txt` lists which of our packages may import which third-party package, and every third-party package that `vendor/modules.txt` holds.
- A dependency change is one commit [judgement]: the row, `go.mod`, `go.sum`, `vendor/`, the checksums above, `edges.txt` and the license text in `THIRD_PARTY_NOTICES.md`. Never run `go get`, `go mod tidy` or `go mod vendor` without the matching change here.
- No cgo in the core (decision 4).
