# Copyright 2026 DiMarco Technology Solutions Inc
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Local shortcuts for the checks that CI runs (.github/workflows/ci.yml).
# The Go modules are vendored, so none of these targets downloads anything.

FUZZTIME ?= 30s

.PHONY: test vet fmt-check race fuzz-smoke vectors

# test runs every test in the module, with no filters (design section 9).
# Each test binary gets 30 minutes, as in CI on Linux and macOS (Windows
# gets 60 there), not go test's default of 10: on 2026-12-27 the default
# stopped internal/engine's tests at 600 s, and with 30 minutes they passed
# in 614 s [measured, darwin/arm64, Go 1.26.0].
test:
	go test -timeout 30m ./...

vet:
	go vet ./...

# fmt-check fails, naming the files, if gofmt would change any Go file
# outside vendor/ and hidden folders.
fmt-check:
	@files=$$(find . -path ./vendor -prune -o -name '.?*' -prune -o -name '*.go' -type f -print | xargs gofmt -l) || exit 1; \
	if [ -n "$$files" ]; then printf 'gofmt would change:\n%s\n' "$$files" >&2; exit 1; fi

# race runs the tests under the race detector, which needs cgo (design 11.5).
# Each test binary gets 45 minutes, as in CI, not go test's default of 10:
# internal/tree's tests take minutes under the race detector.
race:
	CGO_ENABLED=1 go test -race -count=1 -timeout 45m ./...

# fuzz-smoke runs each target in ci/fuzz-targets.txt for FUZZTIME, 30
# seconds unless given (design 11.2, [judgement] there), through
# ci/fuzz.sh, the same script CI runs. A malformed line, a target that does
# not exist or an empty list fails.
fuzz-smoke:
	bash ci/fuzz.sh $(FUZZTIME)

# vectors rewrites the golden test vectors in testdata/vectors from the
# reference code: it runs TestVectors in internal/format with its
# -update-vectors flag, which deletes the folder, writes every vector of the
# format specification's table again (F-148; design 6.9, condition D2) and
# then checks the files it wrote. Doctor's report on the golden vault of
# vault-small names that vault's files, so it then rewrites
# cmd/cloudcrypt/testdata/doctor-vault-small.txt through
# TestRunDoctorGoldenVault's -update-golden flag. Last, it writes each vault
# vector's tree listing, expected-tree.txt (F-211), from the reference
# merge, through TestMergeGoldenVaults' -update-trees flag in
# internal/tree, which internal/format sits below (M2 design 11.1). Run it
# only when the format or the merge changes, and say why in the commit; a
# plain go test checks the vectors, the report and the trees without
# rewriting them.
vectors:
	go test ./internal/format -run '^TestVectors$$' -count=1 -args -update-vectors
	go test ./cmd/cloudcrypt -run '^TestRunDoctorGoldenVault$$' -count=1 -args -update-golden
	go test ./internal/tree -run '^TestMergeGoldenVaults$$' -count=1 -args -update-trees
