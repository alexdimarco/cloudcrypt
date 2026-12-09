// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command mustrun checks the output of go test -json against the must-run
// list, so that a skipped or missing test suite fails CI instead of passing
// it (design 11.5).
//
// Usage:
//
//	go test -json ./... > test.json
//	go run ./internal/tools/mustrun -list ci/must-run.txt test.json
//
// The list holds one package import path per line; "#" starts a comment.
// mustrun exits 1, naming each problem, when any test or package failed;
// when a listed package did not run, did not finish, ran no tests or
// skipped a test; when a package ran tests but is not listed; or when the
// input holds no test events. It exits 2 on a usage or input error and 0
// when all is well.
package main

import (
	"bufio"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"sort"
	"strings"
)

// event is the part of one go test -json (test2json) event mustrun reads.
// Build failures since Go 1.24 arrive as "build-fail" events that name the
// package in ImportPath.
type event struct {
	Action     string
	Package    string
	Test       string
	ImportPath string
}

// pkgState collects what the stream said about one package.
type pkgState struct {
	result  string          // package-level "pass", "fail" or "skip"; "" if none
	tests   map[string]bool // every test or subtest with a test event
	failed  []string
	skipped []string
}

// summary counts what a clean stream covered.
type summary struct{ packages, tests int }

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

// run is the command with its arguments and output streams; it returns the
// exit code.
func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mustrun", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listPath := fs.String("list", "", "the must-run list, one package import path per line")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: mustrun -list ci/must-run.txt test.json")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}
	if *listPath == "" || fs.NArg() != 1 {
		fs.Usage()
		return 2
	}
	list, err := readListFile(*listPath)
	if err != nil {
		fmt.Fprintf(stderr, "mustrun: %v\n", err)
		return 2
	}
	f, err := os.Open(fs.Arg(0))
	if err != nil {
		fmt.Fprintf(stderr, "mustrun: %v\n", err)
		return 2
	}
	defer f.Close()
	problems, sum, err := check(list, f)
	if err != nil {
		fmt.Fprintf(stderr, "mustrun: %s: %v\n", fs.Arg(0), err)
		return 2
	}
	if len(problems) > 0 {
		for _, p := range problems {
			fmt.Fprintf(stderr, "mustrun: %s\n", p)
		}
		fmt.Fprintf(stderr, "mustrun: %d problem(s)\n", len(problems))
		return 1
	}
	fmt.Fprintf(stdout, "mustrun: ok: %d listed packages ran %d tests, none skipped or failed\n", sum.packages, sum.tests)
	return 0
}

// readListFile opens and reads the must-run list.
func readListFile(name string) ([]string, error) {
	f, err := os.Open(name)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	list, err := readList(f)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	return list, nil
}

// readList reads one package import path per line, ignoring blank lines and
// text after "#". A repeated, malformed or empty list is an error.
func readList(r io.Reader) ([]string, error) {
	var list []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(r)
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
			continue
		case strings.ContainsAny(line, " \t"):
			return nil, fmt.Errorf("line %d: want one import path, got %q", n, line)
		case seen[line]:
			return nil, fmt.Errorf("line %d: %s is listed twice", n, line)
		}
		seen[line] = true
		list = append(list, line)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(list) == 0 {
		return nil, errors.New("the must-run list names no packages")
	}
	return list, nil
}

// check reads a go test -json stream and returns every problem against the
// must-run list, sorted, with a summary for a clean run. Input that is not
// a stream of JSON events is an error.
func check(list []string, events io.Reader) ([]string, summary, error) {
	pkgs := map[string]*pkgState{}
	state := func(name string) *pkgState {
		if pkgs[name] == nil {
			pkgs[name] = &pkgState{tests: map[string]bool{}}
		}
		return pkgs[name]
	}
	var problems []string
	testEvents := 0
	dec := json.NewDecoder(events)
	for {
		var e event
		err := dec.Decode(&e)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, summary{}, fmt.Errorf("not go test -json output (near byte %d): %w", dec.InputOffset(), err)
		}
		switch {
		case e.Action == "build-fail":
			problems = append(problems, fmt.Sprintf("build of %s failed", e.ImportPath))
		case e.Package == "":
		case e.Test != "":
			testEvents++
			p := state(e.Package)
			p.tests[e.Test] = true
			switch e.Action {
			case "fail":
				p.failed = append(p.failed, e.Test)
			case "skip":
				p.skipped = append(p.skipped, e.Test)
			}
		case e.Action == "pass" || e.Action == "fail" || e.Action == "skip":
			state(e.Package).result = e.Action
		default:
			state(e.Package)
		}
	}
	if testEvents == 0 {
		problems = append(problems, "the input has no test events at all; was it written by go test -json?")
	}

	listed := map[string]bool{}
	var sum summary
	for _, name := range list {
		listed[name] = true
		p := pkgs[name]
		switch {
		case p == nil:
			problems = append(problems, fmt.Sprintf("%s did not run", name))
		case p.result == "fail":
			// Reported below with every failed package.
		case p.result == "":
			problems = append(problems, fmt.Sprintf("%s did not finish (no package result)", name))
		case len(p.tests) == 0:
			problems = append(problems, fmt.Sprintf("%s ran no tests", name))
		default:
			for _, t := range p.skipped {
				problems = append(problems, fmt.Sprintf("%s: %s was skipped", name, t))
			}
			sum.packages++
			sum.tests += len(p.tests)
		}
	}
	for name, p := range pkgs {
		if p.result == "fail" {
			problems = append(problems, fmt.Sprintf("%s failed", name))
		}
		for _, t := range p.failed {
			problems = append(problems, fmt.Sprintf("%s: %s failed", name, t))
		}
		if len(p.tests) > 0 && !listed[name] {
			problems = append(problems, fmt.Sprintf("%s ran tests but is not in the must-run list; add it", name))
		}
	}
	sort.Strings(problems)
	return problems, sum, nil
}
