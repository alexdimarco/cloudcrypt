// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package format

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"slices"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// TestKeyFileHeaderLayout checks the stored bytes of a first key file
// against the fixed offsets of the header table and the first block's
// framing.
// Rules: F-024, F-026, F-051, F-052, F-054, F-055, F-056, F-060.
// Break it by: in appendKeyFileHeader, write KeyGen before FileGen.
func TestKeyFileHeaderLayout(t *testing.T) {
	v := newKFTestVault(t)
	v.keyGen = 0x01020304
	b := kfTestEncode(t, v.spec(0x0a0b0c0d0e0f))
	be16, be32 := binary.BigEndian.Uint16, binary.BigEndian.Uint32
	checks := []struct {
		name      string
		got, want any
	}{
		{"magic", string(b[0:4]), "CCKY"},
		{"format major", be16(b[4:]), uint16(0)},
		{"format minor", be16(b[6:]), uint16(1)},
		{"minReader", be16(b[8:]), uint16(1)},
		{"minWriter", be16(b[10:]), uint16(1)},
		{"vault id", [16]byte(b[12:28]), v.vaultID},
		{"fileGen", binary.BigEndian.Uint64(b[44:]), uint64(0x0a0b0c0d0e0f)},
		{"key id", [16]byte(b[52:68]), v.keyID},
		{"key generation", be32(b[68:]), uint32(0x01020304)},
		{"names profile", be16(b[72:]), uint16(1)},
		{"memory", be32(b[74:]), uint32(64)},
		{"passes", be32(b[78:]), uint32(1)},
		{"lanes", b[82], byte(1)},
		{"required count", b[83], byte(0)},
		{"optional count", b[84], byte(0)},
		{"first block type", b[85], byte(0x01)},
		{"first block length", be32(b[86:]), uint32(88)},
	}
	for _, c := range checks {
		if c.got != c.want {
			t.Errorf("%s: got %v, want %v", c.name, c.got, c.want)
		}
	}
	other := kfTestEncode(t, v.spec(0))
	if bytes.Equal(b[28:44], other[28:44]) {
		t.Error("two key files share a file salt")
	}
}

// TestKeyFileRoundTrip checks that a vault's first key file opens with the
// password, with the typed recovery key and with the vault key, giving the
// header that was written, the vault key and an empty history; and that each
// slot opens directly under the key and associated data the specification
// names.
// Rules: F-041, F-043, F-048, F-053, F-061, F-062, F-063, F-064, F-072, F-073, F-079, F-147.
// Break it by: in kfRecoveryAD, leave out the key id.
func TestKeyFileRoundTrip(t *testing.T) {
	v := newKFTestVault(t)
	b := kfTestEncode(t, v.spec(0))
	kf := kfTestParse(t, b)
	if kf.PasswordRefused() != nil {
		t.Fatal(kf.PasswordRefused())
	}
	opens := map[string]func() (*OpenedKeyFile, error){
		"password":  func() (*OpenedKeyFile, error) { return kf.UnlockPassword(v.password) },
		"recovery":  func() (*OpenedKeyFile, error) { return kf.UnlockRecovery(v.recovery(t)) },
		"vault key": func() (*OpenedKeyFile, error) { return kf.UnlockWithVaultKey(&v.vk) },
	}
	for name, open := range opens {
		o, err := open()
		if err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		h := o.Header
		if o.VaultKey != v.vk || h.VaultID != v.vaultID || h.KeyID != v.keyID || h.FileGen != 0 ||
			h.Argon != kfTestArgon || len(h.Required)+len(h.Optional) != 0 || len(o.History) != 0 || len(o.Cutoffs) != 0 {
			t.Errorf("%s: opened file differs from what was written: %+v", name, h)
		}
	}

	header, blocks := kfTestSplit(t, b)
	hsum := sha256.Sum256(header)
	pw := blocks[0].body
	pk, err := seal.PasswordKey(v.password, pw[:16], kfTestArgon, kfTestFloor)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := seal.Open(&pk, pw[16:], append([]byte("cc0/ad/password"), hsum[:]...)); err != nil || !bytes.Equal(got, v.vk[:]) {
		t.Errorf("password slot does not open under F-043's key and F-048's data: %v", err)
	}
	rec := blocks[1].body
	rwk, err := seal.RecoveryWrappingKey(&v.rk, rec[:16])
	if err != nil {
		t.Fatal(err)
	}
	immutable := sha256.Sum256(slices.Concat(b[0:4], b[4:6], b[12:28], b[52:68]))
	if got, err := seal.Open(&rwk, rec[16:], append([]byte("cc0/ad/recovery"), immutable[:]...)); err != nil || !bytes.Equal(got, v.vk[:]) {
		t.Errorf("recovery slot does not open under F-147's key and F-048's data: %v", err)
	}
	hist := kfTestSealBlock(t, &v.vk, header[28:44], seal.PurposeHistory, []byte{0, 0}, "cc0/ad/history", header)
	if len(blocks[2].body) != len(hist) {
		t.Errorf("history block of an empty history is %d bytes, want %d", len(blocks[2].body), len(hist))
	}
}

// TestKeyFileReplacementRoundTrip checks a key file written by a key
// replacement (history and a new cutoff block) and a password change after
// it, which copies the recovery slot and the cutoff block byte for byte and
// still opens with the old recovery key.
// Rules: F-034, F-062, F-064, F-065, F-066, F-069, F-070, F-169.
// Break it by: in kfCutoffBodies, seal copied cutoff blocks afresh instead
// of copying their bodies.
func TestKeyFileReplacementRoundTrip(t *testing.T) {
	r := newKFTestReplaced(t)
	o, err := kfTestParse(t, r.replacing).UnlockPassword(r.cur.password)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(o.Header.Required, []string{"cutoff"}) {
		t.Errorf("required features %q, want [cutoff]", o.Header.Required)
	}
	if len(o.History) != 1 || o.History[0].KeyID != r.old.keyID || o.History[0].Key != r.old.vk {
		t.Fatalf("history %+v does not hold the old key", o.History)
	}
	if len(o.Cutoffs) != 1 {
		t.Fatalf("%d cutoff blocks, want 1", len(o.Cutoffs))
	}
	c := o.Cutoffs[0]
	if c.SealingKeyID != r.cur.keyID || !slices.Equal(c.Retired, [][16]byte{r.old.keyID}) || !slices.Equal(c.Runs, []CutoffRun{r.run}) {
		t.Errorf("cutoff %+v differs from what was written", c)
	}

	changed := *r.cur
	changed.password = []byte("third password")
	spec := changed.spec(2)
	spec.RecoveryKey, spec.RecoveryFrom = nil, o
	spec.History, spec.Cutoffs = o.History, o.Cutoffs
	next := kfTestEncode(t, spec)
	_, before := kfTestSplit(t, r.replacing)
	_, after := kfTestSplit(t, next)
	if !bytes.Equal(before[1].body, after[1].body) {
		t.Error("the recovery slot was not copied byte for byte")
	}
	if !bytes.Equal(before[3].body, after[3].body) || after[3].typ != kfBlockCutoff {
		t.Error("the cutoff block was not copied byte for byte")
	}
	kf := kfTestParse(t, next)
	if _, err := kf.UnlockRecovery(r.cur.recovery(t)); err != nil {
		t.Errorf("the old recovery key does not open the new file: %v", err)
	}
	if _, err := kf.UnlockPassword(changed.password); err != nil {
		t.Errorf("the new password does not open the new file: %v", err)
	}
}

// TestKeyFileTamperFailsClosed flips one bit at a time in every byte of a
// key file that holds every block type, and checks that no flip leaves a file
// that opens with the password, the recovery key or the vault key.
// Rules: F-009, F-048, F-052, F-062, F-072, F-073, F-080.
// Break it by: make the keycheck block's associated data hash only the
// header, in both authenticate and encodeKeyFile.
func TestKeyFileTamperFailsClosed(t *testing.T) {
	r := newKFTestReplaced(t)
	header, blocks := kfTestSplit(t, r.replacing)
	regions := []string{"header"}
	for _, bl := range blocks {
		name := map[byte]string{0x01: "password slot", 0x02: "recovery slot", 0x03: "history", 0x84: "cutoff", 0x05: "keycheck"}[bl.typ]
		for range 5 + len(bl.body) {
			regions = append(regions, name)
		}
	}
	regionOf := func(i int) string {
		if i < len(header) {
			return "header"
		}
		return regions[1+i-len(header)]
	}
	covered := map[string]bool{}
	rk := r.cur.recovery(t)
	for i := range r.replacing {
		for _, mask := range []byte{0x01, 0x80} {
			b := bytes.Clone(r.replacing)
			b[i] ^= mask
			covered[regionOf(i)] = true
			kf, err := ParseKeyFile(b, kfTestFloor)
			if err != nil {
				continue
			}
			if _, err := kf.UnlockWithVaultKey(&r.cur.vk); err == nil {
				t.Fatalf("byte %d (%s) ^ %#x: opens with the vault key", i, regionOf(i), mask)
			}
			if _, err := kf.UnlockRecovery(rk); err == nil {
				t.Fatalf("byte %d (%s) ^ %#x: opens with the recovery key", i, regionOf(i), mask)
			}
			// Skip only Argon2id numbers a flip made expensive; the
			// other two ways already failed for them.
			if p := kf.Unverified.Argon; p.MemoryKiB <= 1024 && p.Passes <= 3 {
				if _, err := kf.UnlockPassword(r.cur.password); err == nil {
					t.Fatalf("byte %d (%s) ^ %#x: opens with the password", i, regionOf(i), mask)
				}
			}
		}
	}
	for _, name := range []string{"header", "password slot", "recovery slot", "history", "cutoff", "keycheck"} {
		if !covered[name] {
			t.Errorf("region %s was not tampered", name)
		}
	}
}

// TestKeyFileWrongCredentialsSameError checks that a wrong password, a wrong
// recovery key for the same vault and a keycheck block that does not
// authenticate all give the one same error, also across several files.
// Rules: F-009, F-078.
// Break it by: in openSlot, return a different reason when seal.Open fails.
func TestKeyFileWrongCredentialsSameError(t *testing.T) {
	v := newKFTestVault(t)
	b := kfTestEncode(t, v.spec(0))
	kf := kfTestParse(t, b)
	wrongRK := &RecoveryKey{Key: v.vk, Fingerprint: v.recovery(t).Fingerprint}
	tampered := bytes.Clone(b)
	tampered[len(tampered)-1] ^= 1
	tkf := kfTestParse(t, tampered)

	var errs []error
	_, err := kf.UnlockPassword([]byte("wrong"))
	errs = append(errs, err)
	_, err = kf.UnlockRecovery(wrongRK)
	errs = append(errs, err)
	_, err = tkf.UnlockPassword(v.password)
	errs = append(errs, err)
	_, err = tkf.UnlockRecovery(v.recovery(t))
	errs = append(errs, err)
	_, err = UnlockWithPassword([]*KeyFile{kf, tkf}, []byte("wrong"))
	errs = append(errs, err)
	_, err = UnlockWithRecoveryKey([]*KeyFile{kf, tkf}, wrongRK)
	errs = append(errs, err)
	for i, err := range errs {
		if !errors.Is(err, ErrUnlock) || wire.ClassOf(err) != wire.NotAuthentic || err.Error() != errs[0].Error() {
			t.Errorf("case %d: %v, want the one not-authentic ErrUnlock", i, err)
		}
	}
}

// kfTestWithArgon returns b, a key file with an empty history, with its
// Argon2id numbers replaced and its history and keycheck blocks sealed
// again, as a writer with those numbers would have sealed them. Only the
// password slot, which binds the old header, is then wrong.
func kfTestWithArgon(t *testing.T, b []byte, vk *seal.Key, p seal.ArgonParams) []byte {
	t.Helper()
	b = bytes.Clone(b)
	binary.BigEndian.PutUint32(b[74:], p.MemoryKiB)
	binary.BigEndian.PutUint32(b[78:], p.Passes)
	b[82] = p.Lanes
	header, blocks := kfTestSplit(t, b)
	blocks[2].body = kfTestSealBlock(t, vk, header[28:44], seal.PurposeHistory, []byte{0, 0}, "cc0/ad/history", header)
	return kfTestReseal(t, kfTestJoin(header, blocks...), vk)
}

// TestKeyFileArgonRefusedBeforeWork checks that Argon2id numbers out of
// range or below the floor refuse only the password slot, with no Argon2id
// work, while the rest of the file decodes and the recovery key still opens
// it; and that such files do not count toward the unlock caps.
// Scenario: SC-04 (partial).
// Rules: F-074, F-075, F-076, F-077.
// Break it by: in UnlockPassword, drop the early return on kf.passwordErr.
func TestKeyFileArgonRefusedBeforeWork(t *testing.T) {
	calls := 0
	defer func(f func([]byte, []byte, seal.ArgonParams, seal.Floor) (seal.Key, error)) { passwordKey = f }(passwordKey)
	passwordKey = func(pw, salt []byte, p seal.ArgonParams, f seal.Floor) (seal.Key, error) {
		calls++
		return seal.PasswordKey(pw, salt, p, f)
	}
	v := newKFTestVault(t)
	b := kfTestEncode(t, v.spec(0))
	calls = 0
	cases := []struct {
		name   string
		p      seal.ArgonParams
		reason error
	}{
		{"no lanes", seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 0}, seal.ErrParamsOutOfRange},
		{"17 lanes", seal.ArgonParams{MemoryKiB: 1024, Passes: 1, Lanes: 17}, seal.ErrParamsOutOfRange},
		{"memory over 1 GiB", seal.ArgonParams{MemoryKiB: 1<<20 + 1, Passes: 1, Lanes: 1}, seal.ErrParamsOutOfRange},
		{"11 passes", seal.ArgonParams{MemoryKiB: 64, Passes: 11, Lanes: 1}, seal.ErrParamsOutOfRange},
		{"no passes", seal.ArgonParams{MemoryKiB: 64, Passes: 0, Lanes: 1}, seal.ErrBelowFloor},
		{"under 8 KiB per lane", seal.ArgonParams{MemoryKiB: 120, Passes: 1, Lanes: 16}, seal.ErrBelowFloor},
		{"memory below the floor", seal.ArgonParams{MemoryKiB: 32, Passes: 1, Lanes: 1}, seal.ErrBelowFloor},
	}
	for _, c := range cases {
		kf, err := ParseKeyFile(kfTestWithArgon(t, b, &v.vk, c.p), kfTestFloor)
		if err != nil {
			t.Fatalf("%s: the file is refused, not only its password slot: %v", c.name, err)
		}
		refused := kf.PasswordRefused()
		if wire.ClassOf(refused) != wire.PasswordCostRefused || !errors.Is(refused, c.reason) {
			t.Errorf("%s: PasswordRefused = %v, want class password cost refused and %v", c.name, refused, c.reason)
		}
		if _, err := kf.UnlockPassword(v.password); !errors.Is(err, c.reason) {
			t.Errorf("%s: UnlockPassword = %v, want %v", c.name, err, c.reason)
		}
		if _, err := UnlockWithPassword([]*KeyFile{kf}, v.password); !errors.Is(err, ErrUnlock) {
			t.Errorf("%s: UnlockWithPassword = %v, want ErrUnlock", c.name, err)
		}
		if calls != 0 {
			t.Fatalf("%s: %d Argon2id derivations for a refused slot", c.name, calls)
		}
		if _, err := kf.UnlockRecovery(v.recovery(t)); err != nil {
			t.Errorf("%s: the recovery key does not open the file: %v", c.name, err)
		}
	}
}

// TestKeyFileBelowProductionFloorOpensWithRecovery checks that a key file
// made with the test numbers, read at the production floor, has only its
// password slot refused and still opens with the recovery key.
// Rules: F-075, F-076, F-079, F-083, F-150.
// Break it by: in ParseKeyFile, return the floor's error as the parse error.
func TestKeyFileBelowProductionFloorOpensWithRecovery(t *testing.T) {
	v := newKFTestVault(t)
	b := kfTestEncode(t, v.spec(0))
	kf, err := ParseKeyFile(b, seal.ProductionFloor())
	if err != nil {
		t.Fatal(err)
	}
	if err := kf.PasswordRefused(); !errors.Is(err, seal.ErrBelowFloor) || !strings.Contains(err.Error(), "below this version's minimum password-hashing cost") {
		t.Errorf("PasswordRefused = %v, want the below-floor reason", err)
	}
	o, err := UnlockWithRecoveryKey([]*KeyFile{kf}, v.recovery(t))
	if err != nil {
		t.Fatal(err)
	}
	if o.VaultKey != v.vk {
		t.Error("the recovery key opened the wrong vault key")
	}
}

// TestKeyFileUnknownOptionalBlock checks that an unknown block with the
// must-understand bit clear, after the history block, is skipped and still
// covered by the keycheck block.
// Rules: F-038, F-057, F-072.
// Break it by: in parseBlocks, refuse every unknown block.
func TestKeyFileUnknownOptionalBlock(t *testing.T) {
	v := newKFTestVault(t)
	header, blocks := kfTestSplit(t, kfTestEncode(t, v.spec(0)))
	extra := kfTestBlock{0x06, []byte("later")}
	b := kfTestJoin(header, blocks[0], blocks[1], blocks[2], extra, blocks[3])
	kf, err := ParseKeyFile(b, kfTestFloor)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kf.UnlockWithVaultKey(&v.vk); !errors.Is(err, ErrUnlock) {
		t.Errorf("an added block is not covered by the keycheck block: %v", err)
	}
	if _, err := kfTestParse(t, kfTestReseal(t, b, &v.vk)).UnlockPassword(v.password); err != nil {
		t.Errorf("a resealed file with an unknown optional block does not open: %v", err)
	}
}

// TestParseKeyFileRefusals checks each structural refusal of the header and
// the block framing, with its class and reason, before any key work.
// A block length past the end of the file is malformed however large it is,
// since blocks have no cap of their own (F-056). The common header is
// checked in the order of F-161: minReader (F-029, F-030) before the minor
// (F-027), so minor 0 under minReader 1 is malformed and a newer file says
// "Update CloudCrypt".
// Rules: F-007, F-010, F-020, F-024, F-025, F-027, F-029, F-030, F-031, F-032, F-033, F-034, F-038, F-053, F-055, F-056, F-057, F-058, F-059, F-060, F-061, F-072, F-074, F-086, F-166, F-169, F-174.
// Break it by: in parseBlocks, drop the case that refuses a known block
// number with the wrong must-understand bit.
func TestParseKeyFileRefusals(t *testing.T) {
	r := newKFTestReplaced(t)
	header, blocks := kfTestSplit(t, r.replacing)
	pw, rec, hist, cut, kc := blocks[0], blocks[1], blocks[2], blocks[3], blocks[4]
	parsed := kfTestParse(t, r.replacing).Unverified
	withHeader := func(mod func(h *KeyFileHeader)) []byte {
		h := parsed
		mod(&h)
		return kfTestJoin(appendKeyFileHeader(nil, &h), pw, rec, hist, cut, kc)
	}
	setU16 := func(off int, v uint16) []byte {
		b := bytes.Clone(r.replacing)
		binary.BigEndian.PutUint16(b[off:], v)
		return b
	}
	names := func(n int) []string {
		var s []string
		for i := range n {
			s = append(s, string(rune('a'+i)))
		}
		return s
	}
	var many []kfTestBlock
	for i := range kfMaxCutoffs + 1 {
		many = append(many, kfTestBlock{kfBlockCutoff, bytes.Repeat([]byte{byte(i), byte(i >> 8)}, 60)})
	}
	slices.SortFunc(many, func(a, b kfTestBlock) int {
		ha, hb := sha256.Sum256(a.body), sha256.Sum256(b.body)
		return bytes.Compare(ha[:], hb[:])
	})
	cut2 := kfTestBlock{kfBlockCutoff, bytes.Repeat([]byte{7}, 120)}
	lo, hi := cut, cut2
	if hl, hh := sha256.Sum256(lo.body), sha256.Sum256(hi.body); bytes.Compare(hl[:], hh[:]) > 0 {
		lo, hi = hi, lo
	}

	cases := []struct {
		name   string
		b      []byte
		class  wire.Class
		reason error
	}{
		{"too large", make([]byte, KeyFileMaxSize+1), wire.TooLarge, wire.ErrOverCap},
		{"empty", nil, wire.Malformed, wire.ErrEndOfInput},
		{"three bytes", []byte("CCK"), wire.Malformed, wire.ErrEndOfInput},
		{"pack magic", append([]byte("CCPK"), r.replacing[4:]...), wire.Malformed, errKFMagic},
		{"format major 1", setU16(4, 1), wire.Unsupported, errKFMajor},
		{"format minor 2, rest garbage", append(setU16(6, 2)[:10], 0xff), wire.Unsupported, ErrKeyFileOtherBuild},
		{"format minor 0", setU16(6, 0), wire.Malformed, errKFMinReader},
		{"minReader above the build level", func() []byte { b := setU16(6, 2); binary.BigEndian.PutUint16(b[8:], 2); return b }(), wire.Unsupported, ErrNewerReader},
		{"minReader 0", setU16(8, 0), wire.Malformed, errKFMinReader},
		{"minReader 2", setU16(8, 2), wire.Malformed, errKFMinReader},
		{"minWriter 0", setU16(10, 0), wire.Malformed, errKFMinWriter},
		{"vault id zero", withHeader(func(h *KeyFileHeader) { h.VaultID = [16]byte{} }), wire.Malformed, errKFZeroID},
		{"key id zero", withHeader(func(h *KeyFileHeader) { h.KeyID = [16]byte{} }), wire.Malformed, errKFZeroID},
		{"fileGen 2^63", withHeader(func(h *KeyFileHeader) { h.FileGen = 1 << 63 }), wire.Malformed, errKFFileGen},
		{"names profile 0", setU16(72, 0), wire.Malformed, errKFProfile},
		{"features unsorted", withHeader(func(h *KeyFileHeader) { h.Optional = []string{"b", "a"} }), wire.Malformed, errKFFeature},
		{"feature twice", withHeader(func(h *KeyFileHeader) { h.Optional = []string{"a", "a"} }), wire.Malformed, errKFFeature},
		{"feature in both lists", withHeader(func(h *KeyFileHeader) { h.Required = []string{"a", "cutoff"}; h.Optional = []string{"a"} }), wire.Malformed, errKFFeature},
		{"upper-case feature", withHeader(func(h *KeyFileHeader) { h.Optional = []string{"Big"} }), wire.Malformed, errKFFeature},
		{"empty feature name", withHeader(func(h *KeyFileHeader) { h.Optional = []string{""} }), wire.Malformed, errKFFeature},
		{"17 features", withHeader(func(h *KeyFileHeader) { h.Optional = names(17) }), wire.TooLarge, wire.ErrOverCap},
		{"33-byte feature", withHeader(func(h *KeyFileHeader) { h.Optional = []string{strings.Repeat("a", 33)} }), wire.TooLarge, wire.ErrOverCap},
		{"unknown required feature", withHeader(func(h *KeyFileHeader) { h.Required = []string{"cutoff", "zebra"} }), wire.Unsupported, errKFRequired},
		{"cutoff optional", withHeader(func(h *KeyFileHeader) { h.Required = nil; h.Optional = []string{"cutoff"} }), wire.Malformed, errKFCutoffFlag},
		{"cutoff block not required", withHeader(func(h *KeyFileHeader) { h.Required = nil }), wire.Malformed, errKFCutoffFlag},
		{"cutoff required, no block", kfTestJoin(header, pw, rec, hist, kc), wire.Malformed, errKFCutoffFlag},
		{"type 0x00", kfTestJoin(header, pw, rec, hist, kfTestBlock{0x00, nil}, cut, kc), wire.Malformed, wire.ErrInvalidType},
		{"type 0x80", kfTestJoin(header, pw, rec, hist, kfTestBlock{0x80, nil}, cut, kc), wire.Malformed, wire.ErrInvalidType},
		{"password slot as 0x81", kfTestJoin(header, kfTestBlock{0x81, pw.body}, rec, hist, cut, kc), wire.Malformed, errKFBlockType},
		{"cutoff as 0x04", kfTestJoin(header, pw, rec, hist, kfTestBlock{0x04, cut.body}, kc), wire.Malformed, errKFBlockType},
		{"keycheck as 0x85", kfTestJoin(header, pw, rec, hist, cut, kfTestBlock{0x85, kc.body}), wire.Malformed, errKFBlockType},
		{"unknown must-understand", kfTestJoin(header, pw, rec, hist, kfTestBlock{0x86, nil}, cut, kc), wire.Unsupported, errKFUnknown},
		{"unknown before history", kfTestJoin(header, pw, rec, kfTestBlock{0x06, nil}, hist, cut, kc), wire.Malformed, errKFBlockOrder},
		// F-058: a block is classed by its type byte before its place.
		{"unknown must-understand before the password slot", kfTestJoin(header, kfTestBlock{0x86, nil}, pw, rec, hist, cut, kc), wire.Unsupported, errKFUnknown},
		{"wrong must-understand bit out of place", kfTestJoin(header, pw, kfTestBlock{0x85, kc.body}, rec, hist, cut, kc), wire.Malformed, errKFBlockType},
		{"no keycheck", kfTestJoin(header, pw, rec, hist, cut), wire.Malformed, errKFBlockOrder},
		{"no password slot", kfTestJoin(header, rec, hist, cut, kc), wire.Malformed, errKFBlockOrder},
		{"second password slot", kfTestJoin(header, pw, pw, rec, hist, cut, kc), wire.Malformed, errKFBlockOrder},
		{"history before recovery", kfTestJoin(header, pw, hist, rec, cut, kc), wire.Malformed, errKFBlockOrder},
		{"second history", kfTestJoin(header, pw, rec, hist, hist, cut, kc), wire.Malformed, errKFBlockOrder},
		{"cutoff after keycheck", kfTestJoin(header, pw, rec, hist, kc, cut), wire.Malformed, wire.ErrTrailing},
		{"byte after keycheck", append(bytes.Clone(r.replacing), 0), wire.Malformed, wire.ErrTrailing},
		{"body past the end", r.replacing[:len(r.replacing)-1], wire.Malformed, wire.ErrEndOfInput},
		{"body length 2^32-1", append(append(bytes.Clone(header), 0x01), 0xff, 0xff, 0xff, 0xff), wire.Malformed, wire.ErrEndOfInput},
		{"password slot 87 bytes", kfTestJoin(header, kfTestBlock{0x01, pw.body[:87]}, rec, hist, cut, kc), wire.Malformed, errKFBlockSize},
		{"recovery slot 89 bytes", kfTestJoin(header, pw, kfTestBlock{0x02, append(bytes.Clone(rec.body), 0)}, hist, cut, kc), wire.Malformed, errKFBlockSize},
		{"keycheck 71 bytes", kfTestJoin(header, pw, rec, hist, cut, kfTestBlock{0x05, kc.body[:71]}), wire.Malformed, errKFBlockSize},
		{"257 cutoff blocks", kfTestJoin(header, slices.Concat([]kfTestBlock{pw, rec, hist}, many, []kfTestBlock{kc})...), wire.Malformed, errKFBlockOrder},
		{"cutoff blocks out of hash order", kfTestJoin(header, pw, rec, hist, hi, lo, kc), wire.Malformed, errKFCutoffOrder},
		{"cutoff block twice", kfTestJoin(header, pw, rec, hist, cut, cut, kc), wire.Malformed, errKFCutoffOrder},
	}
	for _, c := range cases {
		kf, err := ParseKeyFile(c.b, kfTestFloor)
		if kf != nil || wire.ClassOf(err) != c.class || !errors.Is(err, c.reason) {
			t.Errorf("%s: got %v (class %v), want class %v and %v", c.name, err, wire.ClassOf(err), c.class, c.reason)
		}
	}
	if _, err := ParseKeyFile(withHeader(func(h *KeyFileHeader) { h.Optional = []string{"later-feature"} }), kfTestFloor); err != nil {
		t.Errorf("an unknown optional feature is refused: %v", err)
	}
}

// TestKeyFileOpenedBlocksChecked checks that a history or cutoff block that
// breaks a rule refuses the whole file as malformed even though its keycheck
// block authenticates.
// Rules: F-042, F-064, F-065, F-066, F-067, F-068, F-080, F-168.
// Break it by: in openCutoff, skip checkCutoff.
func TestKeyFileOpenedBlocksChecked(t *testing.T) {
	r := newKFTestReplaced(t)
	header, blocks := kfTestSplit(t, r.replacing)
	cur, old := r.cur, r.old
	oldEntry := HistoryEntry{KeyID: old.keyID, KeyGen: old.keyGen, Key: old.vk}
	var other [16]byte
	other[0] = 0xee
	run := r.run

	withHistory := func(entries ...HistoryEntry) []byte {
		h := kfTestSealBlock(t, &cur.vk, header[28:44], seal.PurposeHistory, kfTestHistoryPlain(entries...), "cc0/ad/history", header)
		return kfTestJoin(header, blocks[0], blocks[1], kfTestBlock{0x03, h}, blocks[3], blocks[4])
	}
	withCutoff := func(sealingID [16]byte, sealingKey *seal.Key, plain []byte) []byte {
		body := kfTestCutoffBody(t, cur.vaultID, sealingID, sealingKey, plain)
		return kfTestJoin(header, blocks[0], blocks[1], blocks[2], kfTestBlock{kfBlockCutoff, body}, blocks[4])
	}
	retire := func(ids ...[16]byte) [][16]byte { return ids }
	zeroEntry := oldEntry
	zeroEntry.KeyID = [16]byte{}
	currentEntry := oldEntry
	currentEntry.KeyID = cur.keyID
	newerEntry := HistoryEntry{KeyID: other, KeyGen: old.keyGen + 1}
	badRun := run
	badRun.Count = 0
	shortRun := run
	shortRun.NewestSeq = 2
	zeroTagRun := run
	zeroTagRun.DeviceTag = [16]byte{}

	cases := map[string][]byte{
		"history entry with zero key id":      withHistory(zeroEntry),
		"history holds the header key":        withHistory(currentEntry),
		"history entries repeated":            withHistory(oldEntry, oldEntry),
		"history out of order":                withHistory(newerEntry, oldEntry),
		"cutoff sealed under an unknown key":  withCutoff(other, &cur.vk, kfTestCutoffPlain(retire(old.keyID), nil)),
		"cutoff retires a key not in history": withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(other), nil)),
		"cutoff retires the header key":       withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(cur.keyID), nil)),
		"cutoff retires its sealing key":      withCutoff(old.keyID, &old.vk, kfTestCutoffPlain(retire(old.keyID), nil)),
		"cutoff retires nothing":              withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(nil, nil)),
		"cutoff run of zero segments":         withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(old.keyID), []CutoffRun{badRun})),
		"cutoff run newer than its sequence":  withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(old.keyID), []CutoffRun{shortRun})),
		"cutoff runs repeated":                withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(old.keyID), []CutoffRun{run, run})),
		"cutoff run of the all-zero tag":      withCutoff(cur.keyID, &cur.vk, kfTestCutoffPlain(retire(old.keyID), []CutoffRun{zeroTagRun})),
		"cutoff with a trailing byte":         withCutoff(cur.keyID, &cur.vk, append(kfTestCutoffPlain(retire(old.keyID), nil), 0)),
		"cutoff under the wrong key":          withCutoff(cur.keyID, &old.vk, kfTestCutoffPlain(retire(old.keyID), nil)),
	}
	// A history plaintext with one byte too many.
	h := kfTestSealBlock(t, &cur.vk, header[28:44], seal.PurposeHistory, append(kfTestHistoryPlain(oldEntry), 0), "cc0/ad/history", header)
	cases["history with a trailing byte"] = kfTestJoin(header, blocks[0], blocks[1], kfTestBlock{0x03, h}, blocks[3], blocks[4])

	for name, b := range cases {
		kf, err := ParseKeyFile(kfTestReseal(t, b, &cur.vk), kfTestFloor)
		if err != nil {
			// Some breaks show in the block's size, before any key work.
			if wire.ClassOf(err) != wire.Malformed {
				t.Errorf("%s: parse gave %v, want malformed", name, err)
			}
			continue
		}
		if !kf.authenticate(&cur.vk) {
			t.Fatalf("%s: the test file's keycheck does not authenticate", name)
		}
		_, err = kf.UnlockWithVaultKey(&cur.vk)
		if wire.ClassOf(err) != wire.Malformed {
			t.Errorf("%s: got %v, want malformed", name, err)
		}
	}
	if _, err := kfTestParse(t, kfTestReseal(t, withHistory(oldEntry), &cur.vk)).UnlockWithVaultKey(&cur.vk); err != nil {
		t.Errorf("the unchanged history, sealed again, is refused: %v", err)
	}
}

// TestKeyFileHandSealedCutoffOpens checks that a cutoff block sealed by the
// test's own code, from the labels of F-041 and F-048 typed out, opens and
// reads back as the plaintext written. It pins the cutoff key's purpose, the
// associated-data label and the vault-id binding, which a change made in
// both the reader and the encoder would otherwise keep in step.
// Rules: F-041, F-048, F-066.
// Break it by: in kfCutoffAD, leave out the vault id.
func TestKeyFileHandSealedCutoffOpens(t *testing.T) {
	r := newKFTestReplaced(t)
	header, blocks := kfTestSplit(t, r.replacing)
	plain := kfTestCutoffPlain([][16]byte{r.old.keyID}, []CutoffRun{r.run})
	body := kfTestCutoffBody(t, r.cur.vaultID, r.cur.keyID, &r.cur.vk, plain)
	b := kfTestJoin(header, blocks[0], blocks[1], blocks[2], kfTestBlock{kfBlockCutoff, body}, blocks[4])
	o, err := kfTestParse(t, kfTestReseal(t, b, &r.cur.vk)).UnlockWithVaultKey(&r.cur.vk)
	if err != nil {
		t.Fatalf("a hand-sealed cutoff block is refused: %v", err)
	}
	if len(o.Cutoffs) != 1 {
		t.Fatalf("%d cutoff blocks, want 1", len(o.Cutoffs))
	}
	c := o.Cutoffs[0]
	if c.SealingKeyID != r.cur.keyID || !slices.Equal(c.Retired, [][16]byte{r.old.keyID}) || !slices.Equal(c.Runs, []CutoffRun{r.run}) {
		t.Errorf("cutoff %+v differs from the plaintext written", c)
	}
}

// TestKeyFileCutoffRemovalRefused checks the purpose of F-072's keycheck
// binding: a copy of a key file with one of its two cutoff blocks removed
// still parses, but opens with no credential.
// Rules: F-069, F-072, F-073.
// Break it by: make the keycheck's associated data skip the cutoff blocks,
// in both authenticate and encodeKeyFile.
func TestKeyFileCutoffRemovalRefused(t *testing.T) {
	r := newKFTestReplaced(t)
	later := r.run
	later.NewestSeq += 5
	spec := r.cur.spec(1)
	spec.History = []HistoryEntry{{KeyID: r.old.keyID, KeyGen: r.old.keyGen, Key: r.old.vk}}
	for _, run := range []CutoffRun{r.run, later} {
		spec.Cutoffs = append(spec.Cutoffs, Cutoff{SealingKeyID: r.cur.keyID, Retired: [][16]byte{r.old.keyID}, Runs: []CutoffRun{run}})
	}
	b := kfTestEncode(t, spec)
	header, blocks := kfTestSplit(t, b)
	if len(blocks) != 6 || blocks[3].typ != kfBlockCutoff || blocks[4].typ != kfBlockCutoff {
		t.Fatalf("the test file does not hold two cutoff blocks")
	}
	if _, err := kfTestParse(t, b).UnlockWithVaultKey(&r.cur.vk); err != nil {
		t.Fatalf("the whole file does not open: %v", err)
	}
	rk := r.cur.recovery(t)
	for drop := 3; drop <= 4; drop++ {
		kept := slices.Concat(blocks[:drop], blocks[drop+1:])
		kf := kfTestParse(t, kfTestJoin(header, kept...))
		if o, err := kf.UnlockWithVaultKey(&r.cur.vk); !errors.Is(err, ErrUnlock) {
			t.Errorf("block %d removed: the vault key gives %v (%v), want ErrUnlock", drop, err, o != nil)
		}
		if _, err := kf.UnlockPassword(r.cur.password); !errors.Is(err, ErrUnlock) {
			t.Errorf("block %d removed: the password gives %v, want ErrUnlock", drop, err)
		}
		if _, err := kf.UnlockRecovery(rk); !errors.Is(err, ErrUnlock) {
			t.Errorf("block %d removed: the recovery key gives %v, want ErrUnlock", drop, err)
		}
	}
}

// TestCutoffBodyHash checks the hash by which a device records a cutoff
// block in its anchors and compares blocks across key files (M2 design 6.2
// and 7.2; M2-D25). In a key file with three cutoff blocks, each opened
// block's BodyHash is the SHA-256 of that block's body as the file stores
// it, and the hashes ascend strictly in the order the blocks are stored and
// opened (F-169). A later key file that copies the blocks byte for byte
// gives each the same hash, and a block a caller builds, which has no
// stored body, reports none.
// Rules: F-169.
// Break it by: in Cutoff.BodyHash, return the hash of the block's plaintext
// instead of its stored body.
func TestCutoffBodyHash(t *testing.T) {
	r := newKFTestReplaced(t)
	spec := r.cur.spec(1)
	spec.History = []HistoryEntry{{KeyID: r.old.keyID, KeyGen: r.old.keyGen, Key: r.old.vk}}
	var built []Cutoff
	for i := range 3 {
		run := r.run
		run.NewestSeq += uint64(i)
		built = append(built, Cutoff{SealingKeyID: r.cur.keyID, Retired: [][16]byte{r.old.keyID}, Runs: []CutoffRun{run}})
	}
	spec.Cutoffs = built
	b := kfTestEncode(t, spec)
	o, err := kfTestParse(t, b).UnlockWithVaultKey(&r.cur.vk)
	if err != nil {
		t.Fatal(err)
	}
	_, blocks := kfTestSplit(t, b)
	var stored [][]byte
	for _, bl := range blocks {
		if bl.typ == kfBlockCutoff {
			stored = append(stored, bl.body)
		}
	}
	if len(stored) != 3 || len(o.Cutoffs) != 3 {
		t.Fatalf("%d stored and %d opened cutoff blocks, want 3 of each", len(stored), len(o.Cutoffs))
	}
	var sums [][sha256.Size]byte
	for i, c := range o.Cutoffs {
		sum, ok := c.BodyHash()
		if want := sha256.Sum256(stored[i]); !ok || sum != want {
			t.Errorf("block %d: BodyHash %x, %v; want the SHA-256 of its stored body, %x, true", i, sum, ok, want)
		}
		if i > 0 && bytes.Compare(sums[i-1][:], sum[:]) >= 0 {
			t.Errorf("block %d: its hash does not follow the hash of the block before it (F-169)", i)
		}
		sums = append(sums, sum)
	}

	changed := *r.cur
	changed.password = []byte("third password")
	next := changed.spec(2)
	next.History, next.Cutoffs = o.History, o.Cutoffs
	copied, err := kfTestParse(t, kfTestEncode(t, next)).UnlockWithVaultKey(&r.cur.vk)
	if err != nil {
		t.Fatal(err)
	}
	if len(copied.Cutoffs) != len(sums) {
		t.Fatalf("%d cutoff blocks in the copy, want %d", len(copied.Cutoffs), len(sums))
	}
	for i, c := range copied.Cutoffs {
		if sum, ok := c.BodyHash(); !ok || sum != sums[i] {
			t.Errorf("copied block %d: BodyHash %x, %v; want the original's, %x, true", i, sum, ok, sums[i])
		}
	}

	for i, c := range built {
		if sum, ok := c.BodyHash(); ok || sum != [sha256.Size]byte{} {
			t.Errorf("caller-built block %d: BodyHash %x, %v; want a zero hash and false", i, sum, ok)
		}
	}
}

// TestKeyFileCountCaps checks the counts of F-064 and F-068 at their caps:
// 1,024 history entries, 1,024 retired ids and 16,384 runs are read, and one
// more of each is refused by the decoder and by the encoder.
// Rules: F-064, F-068, F-177.
// Break it by: raise kfMaxRuns to 16385.
func TestKeyFileCountCaps(t *testing.T) {
	id := func(i int) (b [16]byte) {
		b[0] = 1
		binary.BigEndian.PutUint32(b[12:], uint32(i))
		return b
	}
	var header [16]byte
	header[0] = 0xff
	history := func(n int) []HistoryEntry {
		out := make([]HistoryEntry, n)
		for i := range out {
			out[i] = HistoryEntry{KeyID: id(i)}
		}
		return out
	}
	retired := func(n int) [][16]byte {
		out := make([][16]byte, n)
		for i := range out {
			out[i] = id(i)
		}
		return out
	}
	runs := func(n int) []CutoffRun {
		out := make([]CutoffRun, n)
		for i := range out {
			out[i] = CutoffRun{DeviceTag: id(i), Count: 1, NewestSeq: 1}
		}
		return out
	}
	if got, err := decodeHistoryPlain(kfTestHistoryPlain(history(1024)...), header); err != nil || len(got) != 1024 {
		t.Errorf("1,024 history entries: %d, %v", len(got), err)
	}
	if _, err := decodeHistoryPlain(kfTestHistoryPlain(history(1025)...), header); wire.ClassOf(err) != wire.Malformed {
		t.Errorf("1,025 history entries: %v, want malformed", err)
	}
	one := retired(1)
	if got, _, err := decodeCutoffPlain(kfTestCutoffPlain(retired(1024), nil)); err != nil || len(got) != 1024 {
		t.Errorf("1,024 retired ids: %d, %v", len(got), err)
	}
	if _, _, err := decodeCutoffPlain(kfTestCutoffPlain(retired(1025), nil)); wire.ClassOf(err) != wire.Malformed {
		t.Errorf("1,025 retired ids: %v, want malformed", err)
	}
	if _, got, err := decodeCutoffPlain(kfTestCutoffPlain(one, runs(16384))); err != nil || len(got) != 16384 {
		t.Errorf("16,384 runs: %d, %v", len(got), err)
	}
	if _, _, err := decodeCutoffPlain(kfTestCutoffPlain(one, runs(16385))); wire.ClassOf(err) != wire.Malformed {
		t.Errorf("16,385 runs: %v, want malformed", err)
	}

	v := newKFTestVault(t)
	refuses := map[string]func(s *KeyFileSpec){
		"1,025 history entries": func(s *KeyFileSpec) { s.History = history(1025) },
		"1,025 retired ids": func(s *KeyFileSpec) {
			s.History = history(1025)
			s.Cutoffs = []Cutoff{{SealingKeyID: s.KeyID, Retired: retired(1025)}}
		},
		"16,385 runs": func(s *KeyFileSpec) {
			s.History = history(1)
			s.Cutoffs = []Cutoff{{SealingKeyID: s.KeyID, Retired: one, Runs: runs(16385)}}
		},
	}
	for name, mod := range refuses {
		spec := v.spec(0)
		mod(spec)
		if _, err := EncodeKeyFile(seal.SystemSource(), kfTestFloor, spec); !errors.Is(err, ErrKeyFileSpec) {
			t.Errorf("encoder, %s: %v, want ErrKeyFileSpec", name, err)
		}
	}
	spec := v.spec(0)
	spec.History = history(1)
	spec.Cutoffs = []Cutoff{{SealingKeyID: spec.KeyID, Retired: one, Runs: runs(16384)}}
	o, err := kfTestParse(t, kfTestEncode(t, spec)).UnlockWithVaultKey(&v.vk)
	if err != nil || len(o.Cutoffs) != 1 || len(o.Cutoffs[0].Runs) != 16384 {
		t.Errorf("a file with 16,384 runs does not round-trip: %v", err)
	}
}

// TestKeyFileZeroValuesRefused checks that the exported entry points refuse,
// rather than panic on, values a caller built instead of receiving them from
// a parse or an unlock.
// Rules: F-159, F-177.
// Break it by: remove the nil-file check from UnlockPassword.
func TestKeyFileZeroValuesRefused(t *testing.T) {
	v := newKFTestVault(t)
	kf := kfTestParse(t, kfTestEncode(t, v.spec(0)))
	o, err := kf.UnlockWithVaultKey(&v.vk)
	if err != nil {
		t.Fatal(err)
	}
	var zero KeyFile
	if _, err := zero.UnlockPassword(v.password); !errors.Is(err, ErrUnlock) {
		t.Errorf("zero KeyFile UnlockPassword: %v, want ErrUnlock", err)
	}
	if _, err := zero.UnlockRecovery(v.recovery(t)); err == nil {
		t.Error("zero KeyFile UnlockRecovery opened")
	}
	if _, err := zero.UnlockWithVaultKey(&v.vk); !errors.Is(err, ErrUnlock) {
		t.Errorf("zero KeyFile UnlockWithVaultKey: %v, want ErrUnlock", err)
	}
	if _, err := kf.UnlockRecovery(nil); err == nil {
		t.Error("UnlockRecovery(nil) opened")
	}
	if _, err := kf.UnlockWithVaultKey(nil); !errors.Is(err, ErrUnlock) {
		t.Errorf("UnlockWithVaultKey(nil): %v, want ErrUnlock", err)
	}
	if _, err := UnlockWithPassword([]*KeyFile{nil, &zero}, v.password); !errors.Is(err, ErrUnlock) {
		t.Errorf("UnlockWithPassword with nil and zero files: %v, want ErrUnlock", err)
	}
	if _, err := UnlockWithRecoveryKey([]*KeyFile{nil}, nil); err == nil {
		t.Error("UnlockWithRecoveryKey with nil values opened")
	}
	built := &OpenedKeyFile{Header: o.Header}
	if built.Supersedes(nil) || o.Supersedes(&zero) {
		t.Error("Supersedes reported true for a nil or zero file")
	}
	if KeyForkWinner(o, nil) != o || KeyForkWinner(nil, o) != o || KeyForkWinner(built, o) == nil {
		t.Error("KeyForkWinner did not handle a nil or built file")
	}
	spec := v.spec(1)
	spec.RecoveryKey, spec.RecoveryFrom = nil, built
	if _, err := EncodeKeyFile(seal.SystemSource(), kfTestFloor, spec); !errors.Is(err, ErrKeyFileSpec) {
		t.Errorf("EncodeKeyFile with a built RecoveryFrom: %v, want ErrKeyFileSpec", err)
	}
	if _, err := EncodeKeyFile(seal.SystemSource(), kfTestFloor, nil); !errors.Is(err, ErrKeyFileSpec) {
		t.Errorf("EncodeKeyFile(nil): %v, want ErrKeyFileSpec", err)
	}
	if got := FormatRecoveryKey(nil, v.vaultID); got != "" {
		t.Errorf("FormatRecoveryKey(nil) = %q, want empty", got)
	}
}

// TestEncodeKeyFileRefuses checks that the encoder refuses, with
// ErrKeyFileSpec and before drawing any randomness, every spec whose file a
// reader would refuse.
// Copied blocks are opened again under the new file's keys, so a wrong
// history key or edited fields cannot let the encoder write a file the
// reader refuses.
// Rules: F-053, F-058, F-062, F-063, F-065, F-067, F-068, F-075, F-166, F-168, F-170, F-177.
// Break it by: in encodeKeyFile, trust a copied cutoff's exported fields
// instead of opening its body again.
func TestEncodeKeyFileRefuses(t *testing.T) {
	r := newKFTestReplaced(t)
	o, err := kfTestParse(t, r.replacing).UnlockWithVaultKey(&r.cur.vk)
	if err != nil {
		t.Fatal(err)
	}
	firstOpened, err := kfTestParse(t, r.first).UnlockWithVaultKey(&r.old.vk)
	if err != nil {
		t.Fatal(err)
	}
	var other [16]byte
	other[0] = 0xee
	cases := map[string]func(s *KeyFileSpec){
		"zero vault id":       func(s *KeyFileSpec) { s.VaultID = [16]byte{} },
		"zero key id":         func(s *KeyFileSpec) { s.KeyID = [16]byte{} },
		"fileGen 2^63":        func(s *KeyFileSpec) { s.FileGen = 1 << 63 },
		"below the floor":     func(s *KeyFileSpec) { s.Argon.MemoryKiB = 32 },
		"no vault key":        func(s *KeyFileSpec) { s.VaultKey = nil },
		"two recovery inputs": func(s *KeyFileSpec) { s.RecoveryFrom = o },
		"no recovery input":   func(s *KeyFileSpec) { s.RecoveryKey = nil },
		"recovery slot of another key": func(s *KeyFileSpec) {
			s.RecoveryKey, s.RecoveryFrom = nil, firstOpened
		},
		"history repeats a key": func(s *KeyFileSpec) { s.History = append(s.History, s.History[0]) },
		"history holds the header key": func(s *KeyFileSpec) {
			s.History = append(s.History, HistoryEntry{KeyID: s.KeyID})
		},
		"new cutoff under an unknown key": func(s *KeyFileSpec) { s.Cutoffs[0].SealingKeyID = other },
		"new cutoff retires a key not in history": func(s *KeyFileSpec) {
			s.Cutoffs[0].Retired = [][16]byte{other}
		},
		"copied cutoff into a file without that history": func(s *KeyFileSpec) {
			s.History, s.Cutoffs = nil, o.Cutoffs
		},
		"copied cutoff sealed under a key not in the file": func(s *KeyFileSpec) {
			s.KeyID, s.History = r.old.keyID, nil
			s.Cutoffs = o.Cutoffs
		},
		"retired key newer than its sealing key": func(s *KeyFileSpec) {
			s.KeyGen = 0
			s.History[0].KeyGen = 5
		},
		"copied recovery slot wraps another vault key": func(s *KeyFileSpec) {
			s.RecoveryKey, s.RecoveryFrom = nil, o
			s.VaultKey = &r.old.vk
		},
		"copied cutoff under a wrong history key": func(s *KeyFileSpec) {
			wrong := s.History[0]
			wrong.KeyID, wrong.KeyGen, wrong.Key = r.cur.keyID, r.cur.keyGen, r.old.vk
			s.KeyID, s.KeyGen = other, r.cur.keyGen+1
			s.History = append(s.History, wrong)
			s.Cutoffs = o.Cutoffs
		},
		"copied cutoff with edited fields": func(s *KeyFileSpec) {
			edited := o.Cutoffs[0]
			edited.Retired = [][16]byte{other}
			s.History = []HistoryEntry{{KeyID: other, KeyGen: r.old.keyGen}}
			s.Cutoffs = []Cutoff{edited}
		},
		"257 cutoff blocks": func(s *KeyFileSpec) {
			for i := range kfMaxCutoffs {
				run := r.run
				run.NewestSeq += uint64(i + 1)
				s.Cutoffs = append(s.Cutoffs, Cutoff{SealingKeyID: s.KeyID, Retired: s.Cutoffs[0].Retired, Runs: []CutoffRun{run}})
			}
		},
	}
	for name, mod := range cases {
		spec := r.cur.spec(2)
		spec.History = []HistoryEntry{{KeyID: r.old.keyID, KeyGen: r.old.keyGen, Key: r.old.vk}}
		spec.Cutoffs = []Cutoff{{SealingKeyID: r.cur.keyID, Retired: [][16]byte{r.old.keyID}, Runs: []CutoffRun{r.run}}}
		mod(spec)
		src := seal.TestOnlySource("refusal")
		b, err := EncodeKeyFile(src, kfTestFloor, spec)
		if b != nil || !errors.Is(err, ErrKeyFileSpec) {
			t.Errorf("%s: got %d bytes and %v, want ErrKeyFileSpec", name, len(b), err)
		}
		got, _ := src.Salt()
		want, _ := seal.TestOnlySource("refusal").Salt()
		if got != want {
			t.Errorf("%s: the encoder drew randomness before refusing", name)
		}
	}
}

// TestUnlockWithPasswordOrder checks the order of F-077 among key files of
// equal fileGen: they are tried in ascending order of object id, whatever
// order the caller gives them in, and copies of one object (F-021) are
// tried once, so the 8-file cap cuts the same files on every device and in
// doctor. Nine files of one fileGen, each with its own password, are given
// in descending order of object id, with a copy of the lowest: the lowest
// opens, and the highest, ninth in the order, is not tried.
// Rules: F-021, F-077.
// Break it by: in kfByFileGen, keep the caller's order among equal
// fileGens.
func TestUnlockWithPasswordOrder(t *testing.T) {
	v := newKFTestVault(t)
	type file struct {
		kf       *KeyFile
		password []byte
		id       wire.ObjectID
	}
	var files []file
	for i := range 9 {
		w := *v
		w.password = []byte("password " + string(rune('a'+i)))
		b := kfTestEncode(t, w.spec(5))
		files = append(files, file{kfTestParse(t, b), w.password, wire.ObjectIDOf(b)})
	}
	slices.SortFunc(files, func(a, b file) int { return bytes.Compare(b.id[:], a.id[:]) })
	lowest, highest := files[len(files)-1], files[0]
	copyOfLowest, err := ParseKeyFile(lowest.kf.raw, kfTestFloor)
	if err != nil {
		t.Fatal(err)
	}
	var given []*KeyFile
	for _, f := range files {
		given = append(given, f.kf)
	}
	given = append(given, copyOfLowest)
	if _, err := UnlockWithPassword(given, lowest.password); err != nil {
		t.Errorf("the file of the lowest object id, given last and twice: %v, want it tried and opened", err)
	}
	if _, err := UnlockWithPassword(given, highest.password); !errors.Is(err, ErrUnlock) {
		t.Errorf("the file of the highest object id, given first: %v, want it not tried (ErrUnlock)", err)
	}
}

// TestUnlockWithPasswordCaps checks that a password is tried on at most 8
// files and 4 distinct sets of Argon2id numbers, newest fileGen first, and
// that files whose password slot is refused do not count.
// Scenario: SC-04 (partial).
// Rules: F-077, F-078.
// Break it by: in UnlockWithPassword, remove the check that stops after
// kfMaxTriedFiles files.
func TestUnlockWithPasswordCaps(t *testing.T) {
	v := newKFTestVault(t)
	right := v.password
	wrong := *v
	wrong.password = []byte("another password")
	files := func(n int, argon func(i int) seal.ArgonParams, floor seal.Floor) []*KeyFile {
		var out []*KeyFile
		for i := range n {
			spec := wrong.spec(uint64(i + 1))
			spec.Argon = argon(i)
			kf, err := ParseKeyFile(kfTestEncode(t, spec), floor)
			if err != nil {
				t.Fatal(err)
			}
			out = append(out, kf)
		}
		spec := v.spec(0)
		spec.Argon = argon(n)
		return append(out, kfTestParse(t, kfTestEncode(t, spec)))
	}
	same := func(int) seal.ArgonParams { return kfTestArgon }
	distinct := func(i int) seal.ArgonParams {
		return seal.ArgonParams{MemoryKiB: 64 + 8*uint32(i), Passes: 1, Lanes: 1}
	}
	cases := []struct {
		name  string
		files []*KeyFile
		opens bool
	}{
		{"8 files", files(7, same, kfTestFloor), true},
		{"9 files", files(8, same, kfTestFloor), false},
		{"4 sets", files(3, distinct, kfTestFloor), true},
		{"5 sets", files(4, distinct, kfTestFloor), false},
		{"refused files do not count", files(9, same, seal.TestOnlyFloor(128, 1)), true},
	}
	for _, c := range cases {
		o, err := UnlockWithPassword(c.files, right)
		if c.opens && (err != nil || o.Header.FileGen != 0) {
			t.Errorf("%s: %v, want the file of fileGen 0 opened", c.name, err)
		}
		if !c.opens && !errors.Is(err, ErrUnlock) {
			t.Errorf("%s: %v, want ErrUnlock", c.name, err)
		}
	}
}

// TestUnlockWithRecoveryKeyFingerprint checks that a recovery key whose
// fingerprint matches no key file is refused before any key work, and that a
// key whose fingerprint matches but whose bytes are wrong gives ErrUnlock.
// Rules: F-079, F-146.
// Break it by: in UnlockRecovery, drop the BelongsTo check.
func TestUnlockWithRecoveryKeyFingerprint(t *testing.T) {
	v := newKFTestVault(t)
	kf := kfTestParse(t, kfTestEncode(t, v.spec(0)))
	otherVault := v.vaultID
	otherVault[0] ^= 0x80
	foreign, err := ParseRecoveryKey(FormatRecoveryKey(&v.rk, otherVault))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kf.UnlockRecovery(foreign); !errors.Is(err, ErrRecoveryKeyOtherVault) {
		t.Errorf("UnlockRecovery = %v, want ErrRecoveryKeyOtherVault", err)
	}
	if _, err := UnlockWithRecoveryKey([]*KeyFile{kf}, foreign); !errors.Is(err, ErrRecoveryKeyOtherVault) {
		t.Errorf("UnlockWithRecoveryKey = %v, want ErrRecoveryKeyOtherVault", err)
	}
	if _, err := UnlockWithRecoveryKey(nil, v.recovery(t)); !errors.Is(err, ErrRecoveryKeyOtherVault) {
		t.Errorf("with no files: %v, want ErrRecoveryKeyOtherVault", err)
	}
	sameVault := v.vaultID
	sameVault[15] ^= 1 // past the first 20 bits
	alike, err := ParseRecoveryKey(FormatRecoveryKey(&v.vk, sameVault))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := kf.UnlockRecovery(alike); !errors.Is(err, ErrUnlock) {
		t.Errorf("a wrong key with a matching fingerprint: %v, want ErrUnlock", err)
	}
}

// TestKeyFilePasswordNFC checks that a password typed in decomposed form
// opens a file made with its composed form.
// Rules: F-044.
// Break it by: in UnlockPassword, pass the password bytes without names.NFC.
func TestKeyFilePasswordNFC(t *testing.T) {
	v := newKFTestVault(t)
	v.password = []byte("café")
	kf := kfTestParse(t, kfTestEncode(t, v.spec(0)))
	if _, err := kf.UnlockPassword([]byte("café")); err != nil {
		t.Errorf("the decomposed password does not open the file: %v", err)
	}
}

// TestSlotKeysHelperOpensSlots checks the test-only helper TestOnlySlotKeys
// (the main Claude session's decision J62 of 2026-12-19), on which the
// engine's search of a device's state for every derived key rests, so that
// search cannot pass while looking for the wrong bytes: the password
// wrapping key it gives opens the password slot, and the recovery wrapping
// key the recovery slot, each to the vault key; the password is
// NFC-normalised first, so its decomposed form gives the same key; a wrong
// password gives a key that opens nothing; and a nil password or recovery
// key leaves its key zero.
// Rules: F-043, F-060, F-061.
// Break it by: in TestOnlySlotKeys, derive the password wrapping key over
// the recovery slot's salt (the password slot does not open).
func TestSlotKeysHelperOpensSlots(t *testing.T) {
	v := newKFTestVault(t)
	v.password = []byte("café au lait")
	kf := kfTestParse(t, kfTestEncode(t, v.spec(0)))
	pw, rec, err := TestOnlySlotKeys(kf, v.password, v.recovery(t))
	if err != nil {
		t.Fatal(err)
	}
	h := &kf.Unverified
	for _, c := range []struct {
		name     string
		key      seal.Key
		slot, ad []byte
	}{
		{"the password slot", pw, kf.passwordSlot, kfHeaderAD(kfADPassword, kf.raw[:kf.headerEnd])},
		{"the recovery slot", rec, kf.recoverySlot, kfRecoveryAD(h.VaultID, h.KeyID)},
	} {
		got, err := seal.Open(&c.key, c.slot[seal.SaltSize:], c.ad)
		if err != nil || !bytes.Equal(got, v.vk[:]) {
			t.Errorf("%s does not open to the vault key under the helper's key: %v", c.name, err)
		}
	}
	nfd, _, err := TestOnlySlotKeys(kf, []byte("café au lait"), nil)
	if err != nil || nfd != pw {
		t.Errorf("the decomposed password gives another key (%v); want the composed form's", err)
	}
	wrong, none, err := TestOnlySlotKeys(kf, []byte("a wrong password"), nil)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := seal.Open(&wrong, kf.passwordSlot[seal.SaltSize:], kfHeaderAD(kfADPassword, kf.raw[:kf.headerEnd])); err == nil {
		t.Error("a wrong password's key opens the password slot")
	}
	if none != (seal.Key{}) {
		t.Error("with no recovery key, the helper gives a recovery wrapping key that is not zero")
	}
	if _, rec2, err := TestOnlySlotKeys(kf, nil, v.recovery(t)); err != nil || rec2 != rec {
		t.Errorf("with no password, the recovery wrapping key differs (%v)", err)
	}
}

// TestKeyFileSupersedes checks that a key file is superseded only by a file
// whose history entry for its key authenticates its keycheck block, so a
// made-up entry cannot retire a real key.
// Rules: F-167.
// Break it by: in Supersedes, return true when the key id is listed,
// without calling authenticate.
func TestKeyFileSupersedes(t *testing.T) {
	r := newKFTestReplaced(t)
	first, replacing := kfTestParse(t, r.first), kfTestParse(t, r.replacing)
	o, err := replacing.UnlockWithVaultKey(&r.cur.vk)
	if err != nil {
		t.Fatal(err)
	}
	if !o.Supersedes(first) {
		t.Error("the replacing file does not supersede the first")
	}
	oldOpened, err := first.UnlockWithVaultKey(&r.old.vk)
	if err != nil {
		t.Fatal(err)
	}
	if oldOpened.Supersedes(replacing) {
		t.Error("the first file supersedes the replacing one")
	}
	forger := *r.old
	forger.rotate(t)
	spec := forger.spec(5)
	spec.History = []HistoryEntry{{KeyID: r.cur.keyID, KeyGen: 0, Key: forger.rk}}
	forged, err := kfTestParse(t, kfTestEncode(t, spec)).UnlockWithVaultKey(&forger.vk)
	if err != nil {
		t.Fatal(err)
	}
	if forged.Supersedes(replacing) {
		t.Error("a history entry with a made-up key supersedes a real key file")
	}
}

// TestKeyForkWinner checks that the winner of a key fork is the file with
// the higher fileGen, ties broken by the larger SHA-256 of its bytes, the
// same whichever order the files are given in.
// Rules: F-085.
// Break it by: in KeyForkWinner, compare the hashes with ">= 2" instead of
// ">= 0", so a tie always returns b.
func TestKeyForkWinner(t *testing.T) {
	a, b := newKFTestVault(t), newKFTestVault(t)
	b.vaultID = a.vaultID
	open := func(v *kfTestVault, fileGen uint64) *OpenedKeyFile {
		o, err := kfTestParse(t, kfTestEncode(t, v.spec(fileGen))).UnlockWithVaultKey(&v.vk)
		if err != nil {
			t.Fatal(err)
		}
		return o
	}
	oa, ob := open(a, 3), open(b, 4)
	if KeyForkWinner(oa, ob) != ob || KeyForkWinner(ob, oa) != ob {
		t.Error("the higher fileGen does not win")
	}
	ob = open(b, 3)
	ha, hb := sha256.Sum256(oa.file.raw), sha256.Sum256(ob.file.raw)
	want := oa
	if bytes.Compare(hb[:], ha[:]) > 0 {
		want = ob
	}
	if KeyForkWinner(oa, ob) != want || KeyForkWinner(ob, oa) != want {
		t.Error("an equal fileGen is not broken by the larger file hash")
	}
}

// TestEncodeKeyFileWithMinWriter checks the test-only writer of a key file
// with a chosen minWriter, which the tests of the effective minWriter need
// (design M2 4.10). The header holds the chosen value at offset 10; the
// file parses and opens with the password, the recovery key and the vault
// key, and the opened header carries the value. The slots and the keycheck
// block bind the header (F-052), so writing minWriter 1 back makes every
// unlock fail. With minWriter 1 it writes the same bytes as EncodeKeyFile
// from the same random stream, and minWriter 0, which a reader refuses as
// malformed (F-031), is refused before anything is drawn (F-177).
// Rules: F-031, F-051, F-052, F-177.
// Break it by: in encodeKeyFile, write kfMinWriter into the header instead
// of minWriter.
func TestEncodeKeyFileWithMinWriter(t *testing.T) {
	v := newKFTestVault(t)
	for _, mw := range []uint16{2, 0xffff} {
		b, err := TestOnlyEncodeKeyFileWithMinWriter(seal.SystemSource(), kfTestFloor, v.spec(3), mw)
		if err != nil {
			t.Fatalf("minWriter %d: %v", mw, err)
		}
		if got := binary.BigEndian.Uint16(b[10:]); got != mw {
			t.Fatalf("minWriter at offset 10 = %d, want %d", got, mw)
		}
		kf := kfTestParse(t, b)
		if kf.Unverified.MinWriter != mw {
			t.Fatalf("parsed minWriter = %d, want %d", kf.Unverified.MinWriter, mw)
		}
		opens := map[string]func() (*OpenedKeyFile, error){
			"password":  func() (*OpenedKeyFile, error) { return kf.UnlockPassword(v.password) },
			"recovery":  func() (*OpenedKeyFile, error) { return kf.UnlockRecovery(v.recovery(t)) },
			"vault key": func() (*OpenedKeyFile, error) { return kf.UnlockWithVaultKey(&v.vk) },
		}
		for name, open := range opens {
			o, err := open()
			if err != nil || o.Header.MinWriter != mw || o.Header.FileGen != 3 || o.VaultKey != v.vk {
				t.Fatalf("minWriter %d, %s: %+v, %v", mw, name, o, err)
			}
		}

		c := slices.Clone(b)
		binary.BigEndian.PutUint16(c[10:], 1)
		kc := kfTestParse(t, c)
		if _, err := kc.UnlockPassword(v.password); !errors.Is(err, ErrUnlock) {
			t.Fatalf("minWriter %d written back to 1, password: %v; want ErrUnlock", mw, err)
		}
		if _, err := kc.UnlockRecovery(v.recovery(t)); !errors.Is(err, ErrUnlock) {
			t.Fatalf("minWriter %d written back to 1, recovery key: %v; want ErrUnlock", mw, err)
		}
		if _, err := kc.UnlockWithVaultKey(&v.vk); !errors.Is(err, ErrUnlock) {
			t.Fatalf("minWriter %d written back to 1, vault key: %v; want ErrUnlock", mw, err)
		}
	}

	plain, err := EncodeKeyFile(seal.TestOnlySource("format-keyfile-min-writer"), kfTestFloor, v.spec(0))
	if err != nil {
		t.Fatal(err)
	}
	one, err := TestOnlyEncodeKeyFileWithMinWriter(seal.TestOnlySource("format-keyfile-min-writer"), kfTestFloor, v.spec(0), 1)
	if err != nil || !bytes.Equal(one, plain) {
		t.Fatalf("minWriter 1 differs from EncodeKeyFile's bytes from the same stream (%v)", err)
	}

	src := seal.TestOnlySource("format-keyfile-min-writer-0")
	if b, err := TestOnlyEncodeKeyFileWithMinWriter(src, kfTestFloor, v.spec(0), 0); !errors.Is(err, ErrKeyFileSpec) || b != nil {
		t.Fatalf("minWriter 0: %d bytes, %v; want ErrKeyFileSpec", len(b), err)
	}
	fresh, err := seal.TestOnlySource("format-keyfile-min-writer-0").Salt()
	if err != nil {
		t.Fatal(err)
	}
	if next, _ := src.Salt(); next != fresh {
		t.Fatal("the refused encode drew from the random source")
	}
}
