// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command cloudcrypt is the command-line client of the CloudCrypt agent
// (design 5.1). It is a thin layer: argument parsing and requests to the
// agent. In this pre-alpha build it has no commands yet.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "cloudcrypt: pre-alpha build; no commands yet (see docs/design-alpha-architecture.md)")
	os.Exit(2)
}
