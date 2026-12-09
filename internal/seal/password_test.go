// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/argon2"
)

// atFloor is the smallest parameter set the production floor accepts.
var atFloor = ArgonParams{MemoryKiB: 262144, Passes: 3, Lanes: 1}

// TestProductionFloorPinned pins the production floor at 256 MiB (262144
// KiB) and 3 passes (design 6.2, revision 6 note).
// Rules: F-075.
// Break it by: change ProductionFloor's memory to 65536 KiB.
func TestProductionFloorPinned(t *testing.T) {
	f := ProductionFloor()
	if f.memoryKiB != 262144 || f.passes != 3 {
		t.Fatalf("ProductionFloor = %d KiB, %d passes; want 262144 KiB, 3 passes", f.memoryKiB, f.passes)
	}
}

// TestFloorCheckBoundaries checks Floor.Check at each boundary: memory 0,
// below the floor, at the floor, at 1 GiB and above; passes 0, 2, 3, 10 and
// 11; lanes 0, 1, 16 and 17; and memory below 8 KiB per lane.
// Scenario: SC-04 (partial).
// Rules: F-075.
// Break it by: in Floor.Check, compare passes with MaxPasses using > MaxPasses+1.
func TestFloorCheckBoundaries(t *testing.T) {
	prod, small := ProductionFloor(), TestOnlyFloor(8, 1)
	with := func(mem, passes uint32, lanes uint8) ArgonParams {
		return ArgonParams{MemoryKiB: mem, Passes: passes, Lanes: lanes}
	}
	cases := []struct {
		name  string
		floor Floor
		p     ArgonParams
		want  error
	}{
		{"memory 0", prod, with(0, 3, 1), ErrBelowFloor},
		{"memory below floor", prod, with(262143, 3, 1), ErrBelowFloor},
		{"memory at floor", prod, atFloor, nil},
		{"memory at 1 GiB", prod, with(1<<20, 3, 1), nil},
		{"memory above 1 GiB", prod, with(1<<20+1, 3, 1), ErrParamsOutOfRange},
		{"memory 1 TiB", prod, with(1<<30, 3, 1), ErrParamsOutOfRange},
		{"passes 0", prod, with(262144, 0, 1), ErrBelowFloor},
		{"passes 2", prod, with(262144, 2, 1), ErrBelowFloor},
		{"passes 3", prod, with(262144, 3, 1), nil},
		{"passes 10", prod, with(262144, 10, 1), nil},
		{"passes 11", prod, with(262144, 11, 1), ErrParamsOutOfRange},
		{"lanes 0", prod, with(262144, 3, 0), ErrParamsOutOfRange},
		{"lanes 1", prod, with(262144, 3, 1), nil},
		{"lanes 16", prod, with(262144, 3, 16), nil},
		{"lanes 17", prod, with(262144, 3, 17), ErrParamsOutOfRange},
		{"out of range wins over below floor", prod, with(1<<30, 0, 0), ErrParamsOutOfRange},
		{"below 8 KiB per lane", small, with(31, 1, 4), ErrBelowFloor},
		{"at 8 KiB per lane", small, with(32, 1, 4), nil},
		{"passes 0 under a test floor of 0", TestOnlyFloor(8, 0), with(8, 0, 1), ErrBelowFloor},
	}
	for _, c := range cases {
		err := c.floor.Check(c.p)
		if c.want == nil && err != nil || c.want != nil && !errors.Is(err, c.want) {
			t.Errorf("%s: %+v gives %v, want %v", c.name, c.p, err, c.want)
		}
	}
}

// TestZeroFloorIsProduction checks that a Floor made by neither constructor
// (its zero value) enforces the production floor rather than none.
// Rules: F-075.
// Break it by: remove the zero-value case from Floor.Check.
func TestZeroFloorIsProduction(t *testing.T) {
	var zero Floor
	if err := zero.Check(ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}); !errors.Is(err, ErrBelowFloor) {
		t.Fatalf("zero Floor accepted small numbers: %v", err)
	}
	if err := zero.Check(atFloor); err != nil {
		t.Fatalf("zero Floor refused the production floor: %v", err)
	}
}

// TestCheckErrorNamesValue checks that a refusal carries the offending value,
// so doctor and the status line can say which number was refused.
// Rules: F-075, F-076.
// Break it by: in Floor.Check, return ErrParamsOutOfRange without wrapping it.
func TestCheckErrorNamesValue(t *testing.T) {
	err := ProductionFloor().Check(ArgonParams{MemoryKiB: 1<<20 + 1, Passes: 3, Lanes: 1})
	if err == nil || !strings.Contains(err.Error(), "memory 1048577 KiB") {
		t.Fatalf("error %v does not name the memory value 1048577", err)
	}
	err = ProductionFloor().Check(ArgonParams{MemoryKiB: 262144, Passes: 2, Lanes: 1})
	if err == nil || !strings.Contains(err.Error(), "passes 2") {
		t.Fatalf("error %v does not name the passes value 2", err)
	}
}

// bytesPerRun returns the average bytes allocated by one call of f.
func bytesPerRun(runs int, f func()) uint64 {
	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	for range runs {
		f()
	}
	runtime.ReadMemStats(&after)
	return (after.TotalAlloc - before.TotalAlloc) / uint64(runs)
}

// TestRefusalDoesNoWork checks that a refusal happens before any
// password-hashing work: Check allocates nothing when it accepts and under 1
// KiB when it refuses, including 1 TiB of memory; PasswordKey's refusals
// allocate under 1 KiB and return quickly. PasswordKey is given only numbers
// that would cost about 64 KiB if the check were skipped or came after the
// hashing, so a regression fails here at once instead of making argon2
// allocate 1 TiB on the test machine.
// Scenario: SC-04 (partial).
// Rules: F-075, F-076.
// Break it by: in PasswordKey, run argon2.IDKey before f.Check, or drop the f.Check call.
func TestRefusalDoesNoWork(t *testing.T) {
	prod := ProductionFloor()
	salt := testSalt(0xa0)
	type refusal struct {
		name string
		p    ArgonParams
		want error
	}
	checkOnly := []refusal{
		{"1 TiB of memory", ArgonParams{MemoryKiB: 1 << 30, Passes: 3, Lanes: 1}, ErrParamsOutOfRange},
		{"below the floor, 4 lanes", ArgonParams{MemoryKiB: 65536, Passes: 3, Lanes: 4}, ErrBelowFloor},
	}
	cheap := []refusal{
		{"11 passes over 64 KiB", ArgonParams{MemoryKiB: 64, Passes: 11, Lanes: 1}, ErrParamsOutOfRange},
		{"64 KiB, below the floor", ArgonParams{MemoryKiB: 64, Passes: 3, Lanes: 1}, ErrBelowFloor},
	}
	if n := testing.AllocsPerRun(100, func() { _ = prod.Check(atFloor) }); n != 0 {
		t.Errorf("Check accepting allocates %v times, want 0", n)
	}
	for _, r := range append(checkOnly, cheap...) {
		var err error
		if b := bytesPerRun(100, func() { err = prod.Check(r.p) }); b >= 1024 {
			t.Errorf("%s: Check refusal allocates %d bytes, want under 1 KiB", r.name, b)
		}
		if !errors.Is(err, r.want) {
			t.Errorf("%s: Check gives %v, want %v", r.name, err, r.want)
		}
	}
	for _, r := range cheap {
		start := time.Now()
		var err error
		b := bytesPerRun(100, func() { _, err = PasswordKey([]byte("pw"), salt, r.p, prod) })
		if !errors.Is(err, r.want) {
			t.Errorf("%s: PasswordKey gives %v, want %v", r.name, err, r.want)
		}
		if b >= 1024 {
			t.Errorf("%s: PasswordKey refusal allocates %d bytes, want under 1 KiB", r.name, b)
		}
		if d := time.Since(start); d > time.Second {
			t.Errorf("%s: 100 refusals took %v, want well under a second", r.name, d)
		}
	}
}

// TestPasswordKeyDeterministicAndBound checks that PasswordKey gives the
// same key for the same inputs, equals argon2.IDKey with the parameters in
// the documented order, and changes when the password, the salt or any
// parameter changes. It uses a small test floor so it is fast.
// Rules: F-043.
// Break it by: in PasswordKey, pass p.Passes where p.MemoryKiB goes.
func TestPasswordKeyDeterministicAndBound(t *testing.T) {
	floor := TestOnlyFloor(8, 1)
	base := ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	pw, salt := []byte("correct horse"), testSalt(0xa0)

	derive := func(pw, salt []byte, p ArgonParams) Key {
		t.Helper()
		k, err := PasswordKey(pw, salt, p, floor)
		if err != nil {
			t.Fatalf("PasswordKey(%+v): %v", p, err)
		}
		return k
	}
	k := derive(pw, salt, base)
	if again := derive(pw, salt, base); again != k {
		t.Fatal("same inputs, different keys")
	}
	if want := argon2.IDKey(pw, salt, base.Passes, base.MemoryKiB, base.Lanes, KeySize); string(k[:]) != string(want) {
		t.Fatalf("\n got %x\nwant %x", k[:], want)
	}

	variants := map[string]Key{
		"password":  derive([]byte("correct horsf"), salt, base),
		"salt":      derive(pw, testSalt(0xa1), base),
		"memory":    derive(pw, salt, ArgonParams{MemoryKiB: 72, Passes: 1, Lanes: 1}),
		"passes":    derive(pw, salt, ArgonParams{MemoryKiB: 64, Passes: 2, Lanes: 1}),
		"lanes":     derive(pw, salt, ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 2}),
		"empty pwd": derive(nil, salt, base),
	}
	seen := map[Key]string{k: "base"}
	for name, v := range variants {
		if prev, dup := seen[v]; dup {
			t.Errorf("changing %s gives the same key as %s", name, prev)
		}
		seen[v] = name
	}
}

// TestPasswordKeySaltAndOrder checks that a salt that is not 16 bytes is
// refused, and that the floor is checked before the salt.
// Rules: F-043, F-075.
// Break it by: remove the salt length check from PasswordKey.
func TestPasswordKeySaltAndOrder(t *testing.T) {
	floor := TestOnlyFloor(8, 1)
	ok := ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	for _, salt := range [][]byte{nil, make([]byte, 15), make([]byte, 17)} {
		if _, err := PasswordKey([]byte("pw"), salt, ok, floor); !errors.Is(err, ErrSaltSize) {
			t.Errorf("salt of %d bytes: got %v, want ErrSaltSize", len(salt), err)
		}
	}
	low := ArgonParams{MemoryKiB: 4, Passes: 1, Lanes: 1}
	if _, err := PasswordKey([]byte("pw"), nil, low, floor); !errors.Is(err, ErrBelowFloor) {
		t.Errorf("below floor with a bad salt: got %v, want ErrBelowFloor first", err)
	}
}

// TestPasswordKeyAtProductionFloor derives one key at the real production
// floor (256 MiB, 3 passes, 1 lane). It is skipped only under -short, for
// quick local runs: CI runs without -short, and the must-run list of design
// 11.5 forbids skips there.
// Rules: F-043, F-075.
// Break it by: make PasswordKey refuse memory of 262144 KiB.
func TestPasswordKeyAtProductionFloor(t *testing.T) {
	if testing.Short() {
		t.Skip("derives at 256 MiB; CI runs this without -short")
	}
	k, err := PasswordKey([]byte("correct horse"), testSalt(0xa0), atFloor, ProductionFloor())
	if err != nil {
		t.Fatal(err)
	}
	if k == (Key{}) {
		t.Fatal("derived an all-zero key")
	}
}
