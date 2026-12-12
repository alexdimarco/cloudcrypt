#!/usr/bin/env bash
# Copyright 2026 DiMarco Technology Solutions Inc
#
# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.

# Runs the fuzz targets in ci/fuzz-targets.txt, each for the time given as
# the first argument (default 30s): the per-change fuzz smoke, the nightly
# run and "make fuzz-smoke" all call this script (design 11.2).
#
# Given at most a time, it runs every target in the order of the list and
# stops at the first that fails: the smoke. Given a time, a shard number and
# a count of shards, as in "bash ci/fuzz.sh 10m 2 3", it runs one shard: the
# nightly run is split into shards that run side by side, so that each fits
# its job's time (M2 design 9.6, condition M2R-40). Target k of the list,
# counting from 0, is in shard k % count + 1, so every target is in exactly
# one shard, the shards differ in size by at most one target, and a target
# keeps its shard while new ones are added at the end of the list. A shard
# runs its targets from the end of the list back, so the newest, whose
# corpora are smallest, run first. It goes on after a target fails, so the
# others still get their time, and then fails, naming the targets that
# failed.
#
# Each new input that widens coverage is minimized for at most 1 second
# (-fuzzminimizetime=1s). With Go's default of 60 seconds, minimizing took
# most of a 30-second run in M2's slice 2, which ran no new input in the
# last 15 to 25 seconds of such runs, and found a bug planted in
# FuzzCacheDecode in 1 of 3 runs, against 3 of 3 with 1 second; those runs
# had this machine's 14 workers, and whether their fuzz caches were empty
# is not known. A failing input is still written, only less minimized.
# Minimizing still takes most of a short run, since every input with new
# coverage costs up to a second. With 4 workers, about a hosted runner's
# cores [recall], and an empty fuzz cache each run, 30-second runs found
# the bugs planted in FuzzCacheDecode and FuzzMerge in 7 of 10 runs each,
# and in 10 of 10 and 9 of 10 once seeds one change from each bug went
# first in their corpora (measured on 2026-12-11 on an Apple M4 Max, whose
# cores are faster than a hosted runner's [judgement]). The bug planted for
# FuzzCacheDecode and FuzzMergeAfterDecode is now in Decode itself, which
# their round trips use too (finding cache/planted-decode-copy-unguarded),
# so a cache only the round trip's unplanted Decode refused no longer
# counts: such runs found it in 8 of 10 and 9 of 10 (measured on 2026-12-11
# and 2026-12-12 on that Mac, under a load average of 20 to 29 from other
# work). At commit 2c727ee such runs found the bugs planted in
# FuzzCacheDecode, FuzzMergeAfterDecode and FuzzMerge in 9 of 10, 10 of 10
# and 8 of 10 runs, at 2 to 29, 1 to 27 and 1 to 29 seconds, 5 of the 27
# finds after 25 seconds (measured on 2026-12-12 on that Mac, under a load
# average of 4 to 11 from other work). FuzzCacheDecode now also checks
# that what Decode returns holds the placement the full placement gives,
# so a folder entry with another hash or in another folder fails it, not
# only one that names a node row out of range: with that check such runs
# found its plant in 10 of 10, at 1 to 16 seconds, and without it in 8 of
# 10, at 1 to 28 seconds, in runs interleaved with those (measured on
# 2026-12-12 on that Mac, at commit 9432677, under a load average of 3 to
# 8). CI runs both planted builds' seeds, not their fuzzing.
#
# A malformed line, a target that does not exist and an empty list all fail,
# because "go test -fuzz" with a name that matches no fuzz target passes.
# A shard number or a count that is not a whole number from 1 to 9999, a
# shard number above the count and a shard with no target fail too. Every
# line, and every target the run takes, is checked before the first target
# runs. A last line without a newline is still read. When a target fails,
# the new failing inputs under its testdata/fuzz folder are printed, since
# CI uploads no files. Run it from the module root.

set -euo pipefail

fuzztime=${1:-30s}
case $# in
0 | 1) shard=1 count=1 sharded= ;;
3) shard=$2 count=$3 sharded=1 ;;
*)
	echo "usage: bash ci/fuzz.sh [fuzztime [shard count]]" >&2
	exit 1
	;;
esac
for v in "$shard" "$count"; do
	case "$v" in '' | 0* | *[!0-9]* | ?????*)
		echo "ci/fuzz.sh: want a shard number and a count of shards, whole numbers from 1 to 9999, got: $shard $count" >&2
		exit 1
		;;
	esac
done
if [ "$shard" -gt "$count" ]; then
	echo "ci/fuzz.sh: shard $shard is above the count of $count shards" >&2
	exit 1
fi

list=ci/fuzz-targets.txt
n=0
while read -r pkg name extra <&3 || [ -n "$pkg" ]; do
	case "$pkg" in '' | '#'*) continue ;; esac
	case "$name" in *[!A-Za-z0-9_]* | '') ok= ;; Fuzz*) ok=1 ;; *) ok= ;; esac
	if [ -z "$ok" ] || [ -n "$extra" ]; then
		echo "$list: want \"package FuzzName\", got: $pkg $name $extra" >&2
		exit 1
	fi
	pkgs[$n]=$pkg
	names[$n]=$name
	n=$((n + 1))
done 3<"$list"
if [ "$n" -eq 0 ]; then
	echo "$list lists no fuzz target" >&2
	exit 1
fi

# The list positions this run takes, in the order it runs them: the whole
# list in order, or this shard's part of it prepended one by one, so that
# it runs from the end of the list back.
run=
m=0
k=0
while [ "$k" -lt "$n" ]; do
	if [ -z "$sharded" ]; then
		run="$run $k"
		m=$((m + 1))
	elif [ $((k % count + 1)) -eq "$shard" ]; then
		run="$k $run"
		m=$((m + 1))
	fi
	k=$((k + 1))
done
if [ "$m" -eq 0 ]; then
	echo "$list: shard $shard of $count holds no target, since the list has $n" >&2
	exit 1
fi

for k in $run; do
	listed=$(go test -list "^${names[$k]}\$" "${pkgs[$k]}")
	if ! printf '%s\n' "$listed" | grep -Fx -- "${names[$k]}" >/dev/null; then
		echo "$list: ${pkgs[$k]} has no fuzz target ${names[$k]}" >&2
		exit 1
	fi
done

if [ -n "$sharded" ]; then
	echo "shard $shard of $count: $m of the $n targets in $list, newest first"
fi
failed=
for k in $run; do
	pkg=${pkgs[$k]}
	name=${names[$k]}
	echo "fuzz $name in $pkg for $fuzztime"
	if ! go test -run '^$' -fuzz "^$name\$" -fuzztime "$fuzztime" -fuzzminimizetime=1s "$pkg"; then
		git ls-files --others --exclude-standard -- "$pkg/testdata/fuzz/$name" |
			while read -r f; do
				echo "== $f"
				cat "$f"
				echo
			done
		if [ -z "$sharded" ]; then
			exit 1
		fi
		failed="$failed $name ($pkg)"
	fi
done
if [ -n "$failed" ]; then
	echo "shard $shard of $count: these fuzz targets failed:$failed" >&2
	exit 1
fi
