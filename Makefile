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
test:
	go test ./...

vet:
	go vet ./...

# fmt-check fails, naming the files, if gofmt would change any Go file
# outside vendor/ and hidden folders.
fmt-check:
	@files=$$(find . -path ./vendor -prune -o -name '.?*' -prune -o -name '*.go' -type f -print | xargs gofmt -l) || exit 1; \
	if [ -n "$$files" ]; then printf 'gofmt would change:\n%s\n' "$$files" >&2; exit 1; fi

# race runs the tests under the race detector, which needs cgo (design 11.5).
race:
	CGO_ENABLED=1 go test -race -count=1 ./...

# fuzz-smoke runs each target in ci/fuzz-targets.txt for FUZZTIME, 30
# seconds unless given (design 11.2, [judgement] there), through
# ci/fuzz.sh, the same script CI runs. A malformed line, a target that does
# not exist or an empty list fails.
fuzz-smoke:
	bash ci/fuzz.sh $(FUZZTIME)

# vectors: the test vectors of design 6.9 arrive with internal/format. This
# target will then regenerate testdata/vectors through a Go test with an
# update flag (delta-check condition D2). Until then it runs the TestVectors
# tests, of which there are none yet, so it checks nothing.
vectors:
	go test ./... -run TestVectors
