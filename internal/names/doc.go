// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package names holds the portable-name rules, NFC normalisation and simple
// case-fold collision keys (design 6.5).
//
// The rules fall into three steps, applied at different times:
//
//   - Storing a name. ValidSegment refuses only what cannot be one name on
//     Linux ("", ".", "..", '/', NUL), so a valid Linux name is never refused
//     at write time. Stored names are NFC.
//   - Comparing names in one folder. CollisionKey gives equal keys to names
//     that a case-insensitive or normalisation-insensitive file system would
//     treat as one. Both nodes are kept; rendering the second is not this
//     package's job.
//   - Materializing a name. Portable says why Windows cannot create a name as
//     is, and PortableForm gives the nearest name it accepts. Such a name is
//     renamed only where it is materialized, and the record keeps the
//     original.
//
// ProfileID names this set of rules, so a key file can record which rules a
// vault was written under (design 6.3).
package names
