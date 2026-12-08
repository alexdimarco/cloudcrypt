// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"fmt"

	"golang.org/x/crypto/argon2"
)

// The ranges any version accepts for Argon2id numbers (design 6.2).
const (
	// MaxMemoryKiB is the most memory, in KiB, a password hash may use: 1 GiB.
	MaxMemoryKiB = 1 << 20
	// MaxPasses is the most passes a password hash may make.
	MaxPasses = 10
	// MinLanes is the fewest lanes a password hash may use.
	MinLanes = 1
	// MaxLanes is the most lanes a password hash may use.
	MaxLanes = 16
)

// ArgonParams are the Argon2id numbers stored with a password slot.
type ArgonParams struct {
	// MemoryKiB is the memory to use, in KiB.
	MemoryKiB uint32
	// Passes is the number of passes over the memory.
	Passes uint32
	// Lanes is the degree of parallelism.
	Lanes uint8
}

// Floor is the minimum password-hashing cost this version accepts. Only
// ProductionFloor is for real use; the zero Floor acts as ProductionFloor.
type Floor struct {
	memoryKiB, passes uint32
}

// ProductionFloor returns the floor every vault must meet: 256 MiB of memory
// and 3 passes (design 6.2, revision 6 note). It is the only floor that code
// outside tests passes (condition D2).
func ProductionFloor() Floor {
	return Floor{memoryKiB: 262144, passes: 3}
}

// TestOnlyFloor returns a lower floor so tests can derive keys quickly. It is
// for tests only (design 6.2, condition D2). It stays in a non-test file so
// other packages' tests can use it; D2 is enforced by the internal/archtest
// rule that fails when a non-test file refers to it.
// A floor of 0 KiB and 0 passes is the zero Floor, which acts as
// ProductionFloor.
func TestOnlyFloor(memoryKiB, passes uint32) Floor {
	return Floor{memoryKiB: memoryKiB, passes: passes}
}

// Check refuses Argon2id numbers before any work or allocation. Lanes outside
// MinLanes..MaxLanes, memory above MaxMemoryKiB or passes above MaxPasses
// give ErrParamsOutOfRange; memory below the floor or below 8 KiB per lane,
// or passes below the floor or below 1, give ErrBelowFloor. The returned
// error names the offending value.
func (f Floor) Check(p ArgonParams) error {
	if f == (Floor{}) {
		f = ProductionFloor()
	}
	switch {
	case p.Lanes < MinLanes || p.Lanes > MaxLanes:
		return fmt.Errorf("%w: lanes %d, allowed %d to %d", ErrParamsOutOfRange, p.Lanes, MinLanes, MaxLanes)
	case p.MemoryKiB > MaxMemoryKiB:
		return fmt.Errorf("%w: memory %d KiB, at most %d", ErrParamsOutOfRange, p.MemoryKiB, MaxMemoryKiB)
	case p.Passes > MaxPasses:
		return fmt.Errorf("%w: passes %d, at most %d", ErrParamsOutOfRange, p.Passes, MaxPasses)
	case p.MemoryKiB < f.memoryKiB || p.MemoryKiB < 8*uint32(p.Lanes):
		return fmt.Errorf("%w: memory %d KiB, at least %d and 8 per lane", ErrBelowFloor, p.MemoryKiB, f.memoryKiB)
	case p.Passes < f.passes || p.Passes < 1:
		return fmt.Errorf("%w: passes %d, at least %d", ErrBelowFloor, p.Passes, max(f.passes, 1))
	}
	return nil
}

// PasswordKey derives a key from a password with Argon2id. It checks p
// against f first and the salt length second, so refused numbers cost no
// work; then it calls argon2.IDKey(password, salt, p.Passes, p.MemoryKiB,
// p.Lanes, 32).
func PasswordKey(password, salt []byte, p ArgonParams, f Floor) (Key, error) {
	if err := f.Check(p); err != nil {
		return Key{}, err
	}
	if len(salt) != SaltSize {
		return Key{}, fmt.Errorf("%w: password salt is %d bytes", ErrSaltSize, len(salt))
	}
	out := argon2.IDKey(password, salt, p.Passes, p.MemoryKiB, p.Lanes, KeySize)
	var k Key
	copy(k[:], out)
	clear(out)
	return k, nil
}
