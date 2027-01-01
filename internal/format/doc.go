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
// whole by OpenPack, or one chunk at a time by OpenPackFrame;
// OpenPackFooter checks a whole pack but its frames, for verified dedup
// (F-096), and OpenPackFooterTail makes the same checks given only a pack's
// first 42 bytes, its size and its tail, for the check that streams the
// pack and never holds it whole. A segment (section 6) is written by
// EncodeSegment and read whole by OpenSegment, all or nothing;
// OpenSegmentChain also gives the chain fields of a segment held for an
// unknown must-understand item (F-036), for the acceptance filter. Its
// records (section 7) are encoded by EncodeRecord and read back through
// Segment.Records. ReadPackHeader and ReadSegmentHeader read a pack's or a
// segment's header from its first 42 bytes.
// IdentifyPack and IdentifySegment check a file against its name before it
// is decoded (F-161); KeyFilePath and ParseKeyFilePath write and read a key
// file's name (F-015), as PackPath and SegmentPath write a pack's and a
// segment's. ParsePack, ParseSegment, DecodeSegmentBody and DecodeRecord are
// the decoders of each layer on its own, for the fuzz targets (F-178).
// Encoders take their randomness from a seal.Source and their times as
// parameters (F-179), and refuse with ErrWouldBeRefused anything a reader
// would refuse (F-177).
package format
