// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command cloudcrypt is the command-line client of CloudCrypt (design 5.1),
// with one grammar: cloudcrypt <verb> [vault] [flags].
//
// This pre-alpha build has one verb, doctor, which reads a vault folder
// offline, without a key or the agent, and lists its key files, packs and
// segments and anything misnamed, damaged, not delivered yet or not part of
// the layout (design 12, M1 item 7). It opens the folder read-only and
// writes nothing to it. The verbs that talk to the agent come with
// milestone M4.
//
// Exit codes, by the command-line contract of design 5.1: 0 ok, 1 failed,
// 2 usage, 5 needs attention, 7 this CloudCrypt is too old for the vault.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"strconv"
	"strings"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
)

// The exit codes of design 5.1 that this build uses.
const (
	exitOK        = 0
	exitFailed    = 1
	exitUsage     = 2
	exitAttention = 5
	exitTooOld    = 7
)

// usage is the line printed for a command line this build does not take.
const usage = "usage: cloudcrypt doctor <vault folder>"

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

// run carries out the command line args, without the program name, and
// returns the exit code.
func run(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 || args[0] != "doctor" {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	return doctor(args[1:], stdout, stderr)
}

// doctor inspects the vault folder args names, prints the report to stdout
// and returns the exit code of its outcome. It takes exactly one argument,
// the folder, and no flags yet: --repair and --accept-folder ask the agent,
// which comes with M4.
func doctor(args []string, stdout, stderr io.Writer) int {
	if len(args) != 1 || args[0] == "" || strings.HasPrefix(args[0], "-") {
		fmt.Fprintln(stderr, usage)
		return exitUsage
	}
	report, err := store.Inspect(context.Background(), args[0], seal.ProductionFloor())
	if err != nil {
		fmt.Fprintf(stderr, "cloudcrypt doctor: cannot read the vault folder %s: %s\n", strconv.Quote(args[0]), reason(err))
		return exitFailed
	}
	if _, err := report.WriteTo(stdout); err != nil {
		fmt.Fprintf(stderr, "cloudcrypt doctor: cannot print the report: %s\n", reason(err))
		return exitFailed
	}
	return exitCode(report.Outcome())
}

// exitCode returns the exit code of an inspection's outcome (design 5.1).
func exitCode(o store.Outcome) int {
	switch o {
	case store.OutcomeHealthy:
		return exitOK
	case store.OutcomeAttention:
		return exitAttention
	case store.OutcomeTooOld:
		return exitTooOld
	}
	return exitFailed
}

// reason returns why err happened, without the path an fs.PathError
// carries, quoted for the terminal.
func reason(err error) string {
	var pe *fs.PathError
	if errors.As(err, &pe) && pe.Err != nil {
		err = pe.Err
	}
	s := strconv.Quote(err.Error())
	return s[1 : len(s)-1]
}
