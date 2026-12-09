// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

const (
	pkgA = "example.com/m/a"
	pkgB = "example.com/m/b"
	pkgC = "example.com/m/c"
)

// ev builds one go test -json line; %q quoting is valid JSON for the plain
// ASCII names these tests use.
func ev(action, pkg, test string) string {
	return fmt.Sprintf("{\"Action\":%q,\"Package\":%q,\"Test\":%q}\n", action, pkg, test)
}

// passing returns the events of a package whose tests all pass.
func passing(pkg string, tests ...string) string {
	s := ev("start", pkg, "")
	for _, t := range tests {
		s += ev("run", pkg, t) + ev("output", pkg, t) + ev("pass", pkg, t)
	}
	return s + ev("pass", pkg, "")
}

// checkStream runs check on a list and a stream and fails t on an error.
func checkStream(t *testing.T, list []string, stream string) []string {
	t.Helper()
	problems, _, err := check(list, strings.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	return problems
}

// wantProblem fails t unless exactly one problem was found and it contains
// every fragment.
func wantProblem(t *testing.T, problems []string, fragments ...string) {
	t.Helper()
	if len(problems) != 1 {
		t.Fatalf("got %d problems %q, want exactly one containing %q", len(problems), problems, fragments)
	}
	for _, f := range fragments {
		if !strings.Contains(problems[0], f) {
			t.Errorf("problem %q does not contain %q", problems[0], f)
		}
	}
}

// TestCheckPass accepts a stream in which every listed package ran and
// passed its tests, including a subtest, and an unlisted package with no
// test files.
//
// Break it by: making check report every listed package as missing.
func TestCheckPass(t *testing.T) {
	stream := passing(pkgA, "TestOne", "TestOne/sub") + passing(pkgB, "TestTwo") +
		ev("start", pkgC, "") + ev("output", pkgC, "") + ev("skip", pkgC, "")
	problems, sum, err := check([]string{pkgA, pkgB}, strings.NewReader(stream))
	if err != nil {
		t.Fatal(err)
	}
	if len(problems) != 0 {
		t.Fatalf("unexpected problems: %q", problems)
	}
	if sum.packages != 2 || sum.tests != 3 {
		t.Errorf("summary %+v, want 2 packages and 3 tests", sum)
	}
}

// TestCheckFail reports a failed test and its failed package.
//
// Break it by: ignoring test-level "fail" events in check.
func TestCheckFail(t *testing.T) {
	stream := ev("start", pkgA, "") + ev("run", pkgA, "TestOne") + ev("fail", pkgA, "TestOne") + ev("fail", pkgA, "")
	problems := checkStream(t, []string{pkgA}, stream)
	want := []string{pkgA + " failed", pkgA + ": TestOne failed"}
	if !slices.Equal(problems, want) {
		t.Errorf("got %q, want %q", problems, want)
	}
}

// TestCheckBuildFail reports a package that failed to build, which has no
// test events at all.
//
// Break it by: ignoring package-level "fail" events in check.
func TestCheckBuildFail(t *testing.T) {
	stream := passing(pkgA, "TestOne") +
		`{"ImportPath":"example.com/m/b","Action":"build-fail"}` + "\n" +
		ev("start", pkgB, "") + ev("fail", pkgB, "")
	problems := checkStream(t, []string{pkgA, pkgB}, stream)
	want := []string{"build of " + pkgB + " failed", pkgB + " failed"}
	if !slices.Equal(problems, want) {
		t.Errorf("got %q, want %q", problems, want)
	}
}

// TestCheckSkip reports a skipped test in a listed package, even when the
// package passed.
//
// Break it by: ignoring test-level "skip" events in check.
func TestCheckSkip(t *testing.T) {
	stream := ev("start", pkgA, "") + ev("run", pkgA, "TestOne") + ev("pass", pkgA, "TestOne") +
		ev("run", pkgA, "TestTwo") + ev("skip", pkgA, "TestTwo") + ev("pass", pkgA, "")
	wantProblem(t, checkStream(t, []string{pkgA}, stream), pkgA, "TestTwo", "skipped")
}

// TestCheckMissing reports a listed package with no events, and one that
// ran no tests (no test files, or a -run pattern matching nothing).
//
// Break it by: making check skip listed packages it saw no events for.
func TestCheckMissing(t *testing.T) {
	wantProblem(t, checkStream(t, []string{pkgA, pkgB}, passing(pkgA, "TestOne")), pkgB, "did not run")
	noFiles := ev("start", pkgB, "") + ev("output", pkgB, "") + ev("skip", pkgB, "")
	wantProblem(t, checkStream(t, []string{pkgA, pkgB}, passing(pkgA, "TestOne")+noFiles), pkgB, "ran no tests")
	noTests := ev("start", pkgB, "") + ev("pass", pkgB, "")
	wantProblem(t, checkStream(t, []string{pkgA, pkgB}, passing(pkgA, "TestOne")+noTests), pkgB, "ran no tests")
}

// TestCheckUnfinished reports a listed package that started tests but has
// no package result, as when the stream was cut off.
//
// Break it by: treating a package with test events as finished.
func TestCheckUnfinished(t *testing.T) {
	stream := ev("start", pkgA, "") + ev("run", pkgA, "TestOne") + ev("pass", pkgA, "TestOne")
	wantProblem(t, checkStream(t, []string{pkgA}, stream), pkgA, "did not finish")
}

// TestCheckUnlisted reports a package that ran tests but is not in the
// must-run list, so a new package cannot be left out.
//
// Break it by: removing the unlisted-package check from check.
func TestCheckUnlisted(t *testing.T) {
	stream := passing(pkgA, "TestOne") + passing(pkgB, "TestTwo")
	wantProblem(t, checkStream(t, []string{pkgA}, stream), pkgB, "not in the must-run list")
}

// TestCheckEmpty reports input with no test events: empty, or only
// package events.
//
// Break it by: removing the no-test-events check from check.
func TestCheckEmpty(t *testing.T) {
	for _, stream := range []string{"", ev("start", pkgA, "") + ev("skip", pkgA, "")} {
		problems := checkStream(t, nil, stream)
		if !strings.Contains(strings.Join(problems, "\n"), "no test events") {
			t.Errorf("stream %q: got %q, want a no-test-events problem", stream, problems)
		}
	}
}

// TestCheckNotJSON returns an error for input that is not go test -json
// output, instead of passing it.
//
// Break it by: making check stop reading at the first decode error and
// return what it has.
func TestCheckNotJSON(t *testing.T) {
	stream := passing(pkgA, "TestOne") + "ok  \texample.com/m/a\t0.1s\n"
	if _, _, err := check([]string{pkgA}, strings.NewReader(stream)); err == nil {
		t.Error("plain go test output gave no error")
	}
}

// TestReadList reads packages and comments, and rejects duplicates and an
// empty list.
//
// Break it by: making readList keep comment lines as package names.
func TestReadList(t *testing.T) {
	got, err := readList(strings.NewReader("# header\n\n" + pkgA + "  # trailing\n" + pkgB + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(got, ",") != pkgA+","+pkgB {
		t.Errorf("got %q", got)
	}
	for _, bad := range []string{"# only a comment\n", pkgA + "\n" + pkgA + "\n", "two words\n"} {
		if _, err := readList(strings.NewReader(bad)); err == nil {
			t.Errorf("readList(%q) gave no error", bad)
		}
	}
}

// TestRun checks the command's exit codes and messages: 0 and a summary
// when all is well, 1 naming each problem, 2 for a usage error.
//
// Break it by: making run return 0 when check finds problems.
func TestRun(t *testing.T) {
	dir := t.TempDir()
	list := filepath.Join(dir, "must-run.txt")
	good := filepath.Join(dir, "good.json")
	bad := filepath.Join(dir, "bad.json")
	for name, data := range map[string]string{
		list: pkgA + "\n",
		good: passing(pkgA, "TestOne"),
		bad:  passing(pkgA, "TestOne") + passing(pkgB, "TestTwo"),
	} {
		if err := os.WriteFile(name, []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cases := []struct {
		args       []string
		code       int
		out, errOn string
	}{
		{[]string{"-list", list, good}, 0, "ok", ""},
		{[]string{"-list", list, bad}, 1, "", pkgB},
		{[]string{good}, 2, "", "usage"},
		{[]string{"-list", list}, 2, "", "usage"},
		{[]string{"-list", filepath.Join(dir, "absent.txt"), good}, 2, "", "absent.txt"},
	}
	for _, c := range cases {
		var stdout, stderr bytes.Buffer
		code := run(c.args, &stdout, &stderr)
		if code != c.code || !strings.Contains(stdout.String(), c.out) || !strings.Contains(stderr.String(), c.errOn) {
			t.Errorf("run(%q) = %d, stdout %q, stderr %q; want %d, %q, %q",
				c.args, code, stdout.String(), stderr.String(), c.code, c.out, c.errOn)
		}
	}
}
