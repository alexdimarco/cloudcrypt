// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Command cloudcrypt-ui will serve the setup and status page on the loopback
// address and is the only program allowed to import net/http (design 5.1,
// T3). Milestone M5; it does nothing yet.
package main

import (
	"fmt"
	"os"
)

func main() {
	fmt.Fprintln(os.Stderr, "cloudcrypt-ui: not built yet (milestone M5)")
	os.Exit(2)
}
