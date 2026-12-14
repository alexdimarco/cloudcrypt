// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Package format holds the pure codecs and byte layouts of
// docs/format-spec.md (design section 6).
//
// The key file (section 4) is parsed and range-checked by ParseKeyFile
// without deriving any key, then authenticated by one of the KeyFile unlock
// methods, which return an OpenedKeyFile; only its header may be recorded.
// The recovery key's displayed form (section 8) is written by
// FormatRecoveryKey and read by ParseRecoveryKey.
//
// A pack (section 5) is written chunk by chunk by a PackBuilder and read
// whole by OpenPack, or one chunk at a time by OpenPackFrame. A segment
// (section 6) is written by EncodeSegment and read whole by OpenSegment,
// all or nothing; its records (section 7) are encoded by EncodeRecord and
// read back through Segment.Records. IdentifyPack and IdentifySegment check
// a file against its name before it is decoded (F-161). ParsePack,
// ParseSegment, DecodeSegmentBody and DecodeRecord are the decoders of each
// layer on its own, for the fuzz targets (F-178). Encoders take their
// randomness from a seal.Source and their times as parameters (F-179), and
// refuse with ErrWouldBeRefused anything a reader would refuse (F-177).
package format
