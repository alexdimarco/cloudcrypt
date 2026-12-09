// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package archtest holds the repository-rule tests and no product code.
//
// The tests read the whole module from the outside: the import graph that
// go list reports for Linux, macOS and Windows, the parsed Go source, go.mod,
// vendor/modules.txt, docs/dependencies.md, ci/fuzz-targets.txt,
// docs/scenarios.md, docs/format-spec.md and ci/rules-later.txt. They fail, naming each violation, when a package
// imports something the allowed-edges table in edges.txt does not list
// (design 5.2), when a third-party package is not on the allowlist (11.5),
// when net/http is imported or linked, even indirectly, outside
// cmd/cloudcrypt-ui (T3), when a process can be started outside
// internal/platform/spawn (T4), when cgo appears (decision 4), when
// internal/sim reaches product code, when product code uses a TestOnly
// identifier (D2), when go.mod and docs/dependencies.md disagree or a module
// is replaced or excluded (11.5), when a fuzz target is missing from
// ci/fuzz-targets.txt (11.2), when the scenario catalogue and the tests
// that cite it disagree (11.3), when a rule of docs/format-spec.md is cited
// by no test and not listed in ci/rules-later.txt, a listed rule already has
// a test, a test cites a number that is not a rule, or a Test or Fuzz
// function of a package that implements the specification cites no rule
// (11.1), and when the independent decoder imports a package of this module
// (F-153).
package archtest
