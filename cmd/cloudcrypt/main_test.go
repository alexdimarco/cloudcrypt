// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package main

import (
	"bytes"
	"encoding/binary"
	"flag"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/store"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// updateGolden rewrites testdata/doctor-vault-small.txt from doctor's
// report instead of comparing with it: go test ./cmd/cloudcrypt -run
// TestRunDoctorGoldenVault -args -update-golden. Run it only after the
// report's format or the vault-small vector changes (make vectors), and say
// why in the commit.
var updateGolden = flag.Bool("update-golden", false, "rewrite testdata/doctor-vault-small.txt from doctor's report")

// goldenVault is the vault folder of the golden test vector vault-small
// (format-spec section 9), and goldenReport the report doctor must print
// for it, which the CI step "Doctor on the golden vault" also checks.
const (
	goldenVault  = "../../testdata/vectors/vault-small/vault"
	goldenReport = "testdata/doctor-vault-small.txt"
)

// cmdVault is a small vault folder in a temporary folder, written by the
// format encoders from a deterministic source: one key file with the test
// vectors' Argon2id numbers (F-150), one pack and one segment.
type cmdVault struct {
	root                   string
	vaultID, keyID         [seal.IDSize]byte
	keyFile, pack, segment string // paths relative to the vault folder
	keyBytes, packBytes    []byte
}

// newCmdVault writes the vault.
func newCmdVault(t *testing.T) *cmdVault {
	t.Helper()
	src := seal.TestOnlySource("cmd-cloudcrypt-doctor")
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	v := &cmdVault{root: t.TempDir()}
	var err error
	v.vaultID, err = src.ID()
	must(err)
	v.keyID, err = src.ID()
	must(err)
	vk, err := src.Key()
	must(err)
	rk, err := src.Key()
	must(err)
	v.keyBytes, err = format.EncodeKeyFile(src, seal.TestOnlyFloor(64, 1), &format.KeyFileSpec{
		VaultID: v.vaultID, KeyID: v.keyID, Argon: seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1},
		VaultKey: &vk, Password: []byte("a password"), RecoveryKey: &rk,
	})
	must(err)
	v.keyFile = "keys/0-" + wire.ObjectIDOf(v.keyBytes).String() + ".cck"
	v.write(t, v.keyFile, v.keyBytes)

	chunk := []byte("one small file")
	pb, err := format.NewPackBuilder(src, &vk, v.keyID)
	must(err)
	entry, err := pb.Add(chunk)
	must(err)
	v.packBytes, err = pb.Finish()
	must(err)
	v.pack = format.PackPath(wire.ObjectIDOf(v.packBytes))
	v.write(t, v.pack, v.packBytes)

	node, err := src.ID()
	must(err)
	tag, err := src.ID()
	must(err)
	const when = 1_765_000_000_000_000_000
	seg, err := format.EncodeSegment(src, &vk, v.keyID,
		&format.Segment{DeviceTag: tag, Seq: 1, Time: when, Label: "test device"},
		[]format.Record{{
			Kind: format.KindPut, NodeID: format.NodeID(node), Name: "notes.txt", NodeKind: format.NodeFile,
			Size: uint64(len(chunk)), Modified: when, Written: when,
			Chunks: []format.ChunkRef{{
				Location: format.InPack, ChunkID: entry.ChunkID, Object: wire.ObjectIDOf(v.packBytes),
				Offset: entry.Offset, SealedLen: entry.SealedLen, PlainLen: entry.PlainLen,
			}},
		}})
	must(err)
	v.segment = format.SegmentPath(wire.ObjectIDOf(seg))
	v.write(t, v.segment, seg)
	return v
}

// write writes b at rel, a path relative to the vault folder, making the
// folders it needs.
func (v *cmdVault) write(t *testing.T, rel string, b []byte) {
	t.Helper()
	p := filepath.Join(v.root, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		t.Fatal(err)
	}
}

// runCmd runs the command line args and returns its exit code and what it
// wrote to standard output and standard error.
func runCmd(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

// TestRunUsage checks the command-line contract of design 5.1 for command
// lines this build does not take: no verb, a verb other than doctor, and
// doctor without exactly one folder or with a flag each print the usage
// line, which lists doctor, to standard error, print nothing to standard
// output and exit 2.
//
// Break it by: in run, return exitFailed for an unknown verb.
func TestRunUsage(t *testing.T) {
	for _, args := range [][]string{
		nil,
		{"help"},
		{"status"},
		{"Doctor", "."},
		{"doctor"},
		{"doctor", ""},
		{"doctor", "one", "two"},
		{"doctor", "--repair"},
		{"doctor", "-h"},
	} {
		code, stdout, stderr := runCmd(args...)
		if code != exitUsage || stdout != "" || stderr != usage+"\n" {
			t.Errorf("cloudcrypt %q: exit %d, stdout %q, stderr %q; want exit 2, no output and the usage line", args, code, stdout, stderr)
		}
	}
	if !strings.Contains(usage, "doctor") {
		t.Errorf("the usage line %q does not list doctor", usage)
	}
}

// TestRunDoctor checks that doctor prints the report to standard output
// and exits by its outcome (design 5.1): 0 for a vault with nothing that
// needs attention, even though its key file's test Argon2id numbers are
// below the production floor, which is listed (F-076); 5 once a byte added
// to a pack makes it "not delivered yet" (F-018, F-161); 7 when every key
// file is of another format minor (F-186); and 1, with nothing on standard
// output, for a folder that does not exist.
// Rules: F-013, F-014, F-015, F-018, F-076, F-161, F-186.
// Break it by: in exitCode, return exitOK for store.OutcomeAttention.
func TestRunDoctor(t *testing.T) {
	v := newCmdVault(t)
	keyFacts := fmt.Sprintf("key file of vault %x, file generation 0, key id %x, key generation 0, password hashing 64 KiB, 1 pass, 1 lane", v.vaultID, v.keyID)
	lines := []string{
		v.keyFile + " password slot refused: below this version's minimum password-hashing cost; the password is not tried on it; " + keyFacts,
		v.segment + fmt.Sprintf(" ok: segment under key id %x", v.keyID),
		v.pack + fmt.Sprintf(" ok: pack under key id %x", v.keyID),
	}
	check := func(name string, wantCode int, want string) {
		t.Helper()
		code, stdout, stderr := runCmd("doctor", v.root)
		if code != wantCode || stdout != want || stderr != "" {
			t.Errorf("%s: exit %d, stderr %q, stdout:\n%s\nwant exit %d, no stderr, stdout:\n%s", name, code, stderr, stdout, wantCode, want)
		}
	}

	check("clean vault", exitOK, strings.Join(append(lines,
		"summary: 1 key file, 1 pack, 1 segment; 2 ok, 1 password slot refused; nothing needs attention"), "\n")+"\n")

	v.write(t, v.pack, append(bytes.Clone(v.packBytes), 'x'))
	lines[2] = v.pack + " not delivered yet: its bytes do not hash to its name"
	check("byte appended to the pack", exitAttention, strings.Join(append(lines,
		"summary: 1 key file, 1 pack, 1 segment; 1 ok, 1 not delivered yet, 1 password slot refused; needs attention"), "\n")+"\n")

	other := bytes.Clone(v.keyBytes)
	binary.BigEndian.PutUint16(other[6:], 2) // the format minor (F-026)
	if err := os.Remove(filepath.Join(v.root, filepath.FromSlash(v.keyFile))); err != nil {
		t.Fatal(err)
	}
	v.write(t, "keys/0-"+wire.ObjectIDOf(other).String()+".cck", other)
	code, stdout, _ := runCmd("doctor", v.root)
	tooOld := "This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.\n"
	if code != exitTooOld || !strings.HasSuffix(stdout, tooOld) {
		t.Errorf("every key file of another minor: exit %d, stdout:\n%s\nwant exit 7 and a summary that ends %q", code, stdout, tooOld)
	}

	code, stdout, stderr := runCmd("doctor", filepath.Join(v.root, "missing"))
	if code != exitFailed || stdout != "" || !strings.HasPrefix(stderr, "cloudcrypt doctor: cannot read the vault folder ") {
		t.Errorf("missing folder: exit %d, stdout %q, stderr %q; want exit 1, no stdout and the reason", code, stdout, stderr)
	}
}

// TestExitCode checks that each outcome of an inspection gives its exit
// code of design 5.1, and that an outcome this build does not know is a
// failure, never a success.
//
// Break it by: in exitCode, return exitOK by default.
func TestExitCode(t *testing.T) {
	for o, want := range map[store.Outcome]int{
		store.OutcomeHealthy:    0,
		store.OutcomeAttention:  5,
		store.OutcomeTooOld:     7,
		store.OutcomeIncomplete: 1,
		0:                       1,
		99:                      1,
	} {
		if got := exitCode(o); got != want {
			t.Errorf("exitCode(%d) = %d, want %d", o, got, want)
		}
	}
}

// TestRunDoctorGoldenVault checks that doctor exits 0 on the golden vault of
// vector vault-small and prints exactly testdata/doctor-vault-small.txt: one
// key file whose test Argon2id numbers are below the production floor
// (F-076, F-150), one pack and three segments, each named as its content
// says (F-013 to F-015). It runs doctor on a copy of the vault, as the CI
// step "Doctor on the golden vault" does, so a build that wrote to the
// vault folder could not damage the checked-in vector, and it checks that
// the copy is unchanged afterwards (F-022).
// Rules: F-013, F-014, F-015, F-022, F-076.
// Break it by: in the store package's vaultFile.facts, write "under key"
// instead of "under key id".
func TestRunDoctorGoldenVault(t *testing.T) {
	golden := os.DirFS(filepath.FromSlash(goldenVault))
	vault := t.TempDir()
	if err := os.CopyFS(vault, golden); err != nil {
		t.Fatal(err)
	}
	code, stdout, stderr := runCmd("doctor", vault)
	if code != exitOK || stderr != "" {
		t.Fatalf("exit %d, stderr %q, stdout:\n%s\nwant exit 0 and no stderr", code, stderr, stdout)
	}
	if diff := cmdTreeDiff(golden, os.DirFS(vault)); diff != "" {
		t.Errorf("doctor changed the vault folder it read: %s", diff)
	}
	if *updateGolden {
		if err := os.MkdirAll(filepath.Dir(goldenReport), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(goldenReport, []byte(stdout), 0o644); err != nil {
			t.Fatal(err)
		}
		t.Logf("wrote %s", goldenReport)
	}
	want, err := os.ReadFile(goldenReport)
	if err != nil {
		t.Fatal(err)
	}
	if stdout != string(want) {
		t.Errorf("doctor's report on %s:\n%s\nwant, from %s:\n%s", goldenVault, stdout, goldenReport, want)
	}
}

// cmdTreeDiff returns "" when the folder trees a and b hold the same names
// with the same bytes, and otherwise the first difference it finds.
func cmdTreeDiff(a, b fs.FS) string {
	read := func(fsys fs.FS) (map[string]string, error) {
		files := map[string]string{}
		err := fs.WalkDir(fsys, ".", func(p string, d fs.DirEntry, err error) error {
			if err != nil || d.IsDir() {
				return err
			}
			data, err := fs.ReadFile(fsys, p)
			files[p] = string(data)
			return err
		})
		return files, err
	}
	fa, err := read(a)
	if err != nil {
		return err.Error()
	}
	fb, err := read(b)
	if err != nil {
		return err.Error()
	}
	for p, data := range fa {
		if got, ok := fb[p]; !ok {
			return p + " is missing"
		} else if got != data {
			return fmt.Sprintf("%s has %d bytes that differ from the %d it had", p, len(got), len(data))
		}
	}
	for p := range fb {
		if _, ok := fa[p]; !ok {
			return p + " was added"
		}
	}
	return ""
}
