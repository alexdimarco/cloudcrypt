#!/usr/bin/env bash
# Copyright 2026 DiMarco Technology Solutions Inc
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Runs each fuzz target in ci/fuzz-targets.txt for the time given as the
# first argument (default 30s): the per-change fuzz smoke, the nightly run
# and "make fuzz-smoke" all call this script (design 11.2).
#
# Each new input that widens coverage is minimized for at most 1 second
# (-fuzzminimizetime=1s). With Go's default of 60 seconds, minimizing took
# most of a 30-second run in M2's slice 2, which ran no new input in the
# last 15 to 25 seconds of such runs, and found a bug planted in
# FuzzCacheDecode in 1 of 3 runs, against 3 of 3 with 1 second. A failing
# input is still written, only less minimized.
#
# A malformed line, a target that does not exist and an empty list all fail,
# because "go test -fuzz" with a name that matches no fuzz target passes.
# A last line without a newline is still read. When a target fails, the new
# failing inputs under its testdata/fuzz folder are printed, since CI
# uploads no files. Run it from the module root.

set -euo pipefail

fuzztime=${1:-30s}
list=ci/fuzz-targets.txt
n=0
while read -r pkg name extra <&3 || [ -n "$pkg" ]; do
	case "$pkg" in '' | '#'*) continue ;; esac
	case "$name" in *[!A-Za-z0-9_]* | '') ok= ;; Fuzz*) ok=1 ;; *) ok= ;; esac
	if [ -z "$ok" ] || [ -n "$extra" ]; then
		echo "$list: want \"package FuzzName\", got: $pkg $name $extra" >&2
		exit 1
	fi
	listed=$(go test -list "^$name\$" "$pkg")
	if ! printf '%s\n' "$listed" | grep -Fx -- "$name" >/dev/null; then
		echo "$list: $pkg has no fuzz target $name" >&2
		exit 1
	fi
	echo "fuzz $name in $pkg for $fuzztime"
	if ! go test -run '^$' -fuzz "^$name\$" -fuzztime "$fuzztime" -fuzzminimizetime=1s "$pkg"; then
		git ls-files --others --exclude-standard -- "$pkg/testdata/fuzz/$name" |
			while read -r f; do
				echo "== $f"
				cat "$f"
				echo
			done
		exit 1
	fi
	n=$((n + 1))
done 3<"$list"
if [ "$n" -eq 0 ]; then
	echo "$list lists no fuzz target" >&2
	exit 1
fi
