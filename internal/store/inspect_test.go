// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/format"
	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// The Argon2id numbers of the test key files, those of the test vectors
// (F-150), and the floor they meet (design D2).
var (
	inspArgon = seal.ArgonParams{MemoryKiB: 64, Passes: 1, Lanes: 1}
	inspFloor = seal.TestOnlyFloor(64, 1)
)

// inspTime is the time the test segment and its record are written at
// (F-179).
const inspTime = 1_765_000_000_000_000_000

// inspVault is a small vault folder that the format encoders and PutNew
// wrote into a temporary folder: one key file, one pack, and one segment
// whose record names the pack's one chunk. Its bytes come from a
// deterministic source, so its names are the same on every run.
type inspVault struct {
	tb             testing.TB
	root           string
	folder         *Folder
	src            *seal.Source
	vaultID, keyID [seal.IDSize]byte
	vk, rk         seal.Key
	// The three files' bytes, and their paths relative to the vault folder.
	keyFileBytes, packBytes, segmentBytes []byte
	keyFile, pack, segment                string
}

// newInspVault writes the vault into a new temporary folder.
func newInspVault(tb testing.TB) *inspVault {
	tb.Helper()
	folder, err := OpenFolder(tb.TempDir())
	if err != nil {
		tb.Fatal(err)
	}
	v := &inspVault{tb: tb, root: folder.Root(), folder: folder, src: seal.TestOnlySource("store-inspect")}
	v.vaultID, v.keyID = v.id(), v.id()
	v.vk, v.rk = v.key(), v.key()
	v.keyFileBytes = v.encodeKeyFile(0, "a password", inspArgon, inspFloor)
	v.keyFile = v.putKeyFile(0, v.keyFileBytes)

	chunk := []byte("the content of one small file")
	pb, err := format.NewPackBuilder(v.src, &v.vk, v.keyID)
	if err != nil {
		tb.Fatal(err)
	}
	entry, err := pb.Add(chunk)
	if err != nil {
		tb.Fatal(err)
	}
	if v.packBytes, err = pb.Finish(); err != nil {
		tb.Fatal(err)
	}
	v.pack = v.put(KindPack, v.packBytes)

	rec := format.Record{
		Kind: format.KindPut, NodeID: format.NodeID(v.id()), Name: "notes.txt",
		NodeKind: format.NodeFile, Size: uint64(len(chunk)), Modified: inspTime, Written: inspTime,
		Chunks: []format.ChunkRef{{
			Location: format.InPack, ChunkID: entry.ChunkID, Object: wire.ObjectIDOf(v.packBytes),
			Offset: entry.Offset, SealedLen: entry.SealedLen, PlainLen: entry.PlainLen,
		}},
	}
	seg := &format.Segment{DeviceTag: v.id(), Seq: 1, Time: inspTime, Label: "test device"}
	if v.segmentBytes, err = format.EncodeSegment(v.src, &v.vk, v.keyID, seg, []format.Record{rec}); err != nil {
		tb.Fatal(err)
	}
	v.segment = v.put(KindSegment, v.segmentBytes)
	return v
}

// id draws an id from the vault's source.
func (v *inspVault) id() [seal.IDSize]byte {
	v.tb.Helper()
	id, err := v.src.ID()
	if err != nil {
		v.tb.Fatal(err)
	}
	return id
}

// key draws a key from the vault's source.
func (v *inspVault) key() seal.Key {
	v.tb.Helper()
	k, err := v.src.Key()
	if err != nil {
		v.tb.Fatal(err)
	}
	return k
}

// encodeKeyFile encodes a key file of the vault's key with the given
// fileGen, password and Argon2id numbers, which must meet floor.
func (v *inspVault) encodeKeyFile(fileGen uint64, password string, argon seal.ArgonParams, floor seal.Floor) []byte {
	v.tb.Helper()
	vk, rk := v.vk, v.rk
	b, err := format.EncodeKeyFile(v.src, floor, &format.KeyFileSpec{
		VaultID: v.vaultID, KeyID: v.keyID, FileGen: fileGen, Argon: argon,
		VaultKey: &vk, Password: []byte(password), RecoveryKey: &rk,
	})
	if err != nil {
		v.tb.Fatal(err)
	}
	return b
}

// putKeyFile writes a key file of fileGen under the name its content gives
// (F-015) and returns its path.
func (v *inspVault) putKeyFile(fileGen uint64, b []byte) string {
	v.tb.Helper()
	name := fmt.Sprintf("%d-%s.cck", fileGen, wire.ObjectIDOf(b))
	if err := v.folder.PutNew(context.Background(), KindKey, name, bytes.NewReader(b)); err != nil {
		v.tb.Fatal(err)
	}
	return "keys/" + name
}

// put writes a pack or a segment under the name its content gives (F-013,
// F-014) and returns its path.
func (v *inspVault) put(kind Kind, b []byte) string {
	v.tb.Helper()
	id := wire.ObjectIDOf(b)
	ext := ".ccp"
	if kind == KindSegment {
		ext = ".ccj"
	}
	name := id.Shard() + "/" + id.String() + ext
	if err := v.folder.PutNew(context.Background(), kind, name, bytes.NewReader(b)); err != nil {
		v.tb.Fatal(err)
	}
	return kind.String() + "/" + name
}

// path returns the operating system's path of rel, a path relative to the
// vault folder with "/" separators.
func (v *inspVault) path(rel string) string {
	return filepath.Join(v.root, filepath.FromSlash(rel))
}

// write writes b at rel, making the folders it needs.
func (v *inspVault) write(rel string, b []byte) {
	v.tb.Helper()
	p := v.path(rel)
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		v.tb.Fatal(err)
	}
	if err := os.WriteFile(p, b, 0o644); err != nil {
		v.tb.Fatal(err)
	}
}

// mkdir makes the folder rel and its parents.
func (v *inspVault) mkdir(rel string) {
	v.tb.Helper()
	if err := os.MkdirAll(v.path(rel), 0o755); err != nil {
		v.tb.Fatal(err)
	}
}

// remove removes the file rel.
func (v *inspVault) remove(rel string) {
	v.tb.Helper()
	if err := os.Remove(v.path(rel)); err != nil {
		v.tb.Fatal(err)
	}
}

// keyFacts is what the line of a key file of the vault's key, with fileGen
// and the test Argon2id numbers, says of it from its header.
func (v *inspVault) keyFacts(fileGen uint64) string {
	return fmt.Sprintf("key file of vault %x, file generation %d, key id %x, key generation 0, password hashing 64 KiB, 1 pass, 1 lane", v.vaultID, fileGen, v.keyID)
}

// packFacts is what the line of a pack of the vault's key says of it.
func (v *inspVault) packFacts() string { return fmt.Sprintf("pack under key id %x", v.keyID) }

// segmentFacts is what the line of a segment of the vault's key says of it.
func (v *inspVault) segmentFacts() string { return fmt.Sprintf("segment under key id %x", v.keyID) }

// clean returns the lines of the vault's three files when nothing is wrong
// with them.
func (v *inspVault) clean() []string {
	return []string{
		v.keyFile + " ok: " + v.keyFacts(0),
		v.segment + " ok: " + v.segmentFacts(),
		v.pack + " ok: " + v.packFacts(),
	}
}

// inspRun inspects the vault folder at root with floor and returns the
// report as doctor prints it, and its outcome.
func inspRun(tb testing.TB, root string, floor seal.Floor) (string, Outcome) {
	tb.Helper()
	r, err := Inspect(context.Background(), root, floor)
	if err != nil {
		tb.Fatalf("Inspect: %v", err)
	}
	var out strings.Builder
	n, err := r.WriteTo(&out)
	if err != nil || n != int64(out.Len()) {
		tb.Fatalf("WriteTo returned %d for %d bytes: %v", n, out.Len(), err)
	}
	return out.String(), r.Outcome()
}

// inspCheck inspects the vault folder at root with floor and fails tb
// unless the report is exactly want and the outcome is wantOutcome.
func inspCheck(tb testing.TB, root string, floor seal.Floor, want string, wantOutcome Outcome) {
	tb.Helper()
	got, outcome := inspRun(tb, root, floor)
	if got != want {
		tb.Errorf("report:\n%s\nwant:\n%s", got, want)
	}
	if outcome != wantOutcome {
		tb.Errorf("outcome %d, want %d", outcome, wantOutcome)
	}
}

// inspExpect is inspCheck with the report given as its item lines, in any
// order, and its summary line, as inspSorted takes them.
func inspExpect(tb testing.TB, root string, floor seal.Floor, lines []string, summary string, wantOutcome Outcome) {
	tb.Helper()
	inspCheck(tb, root, floor, inspSorted(lines, summary), wantOutcome)
}

// inspSorted returns the report that holds exactly the item lines given,
// in ascending byte order of the path each begins with, then the summary.
func inspSorted(lines []string, summary string) string {
	sorted := slices.Clone(lines)
	slices.SortStableFunc(sorted, func(a, b string) int { return strings.Compare(inspLinePath(a), inspLinePath(b)) })
	return inspLines(append(sorted, summary)...)
}

// inspLinePath returns the path a report line begins with: up to the
// first space, or the quoted string, unquoted.
func inspLinePath(line string) string {
	if q, err := strconv.QuotedPrefix(line); err == nil {
		if p, err := strconv.Unquote(q); err == nil {
			return p
		}
	}
	p, _, _ := strings.Cut(line, " ")
	return p
}

// inspLines joins lines, each ended by a line feed, as a report prints them.
func inspLines(lines ...string) string { return strings.Join(lines, "\n") + "\n" }

// inspPatch returns a copy of b with the big-endian u16 at off set to x.
func inspPatch(b []byte, off int, x uint16) []byte {
	b = bytes.Clone(b)
	binary.BigEndian.PutUint16(b[off:], x)
	return b
}

// TestInspectCleanVault checks the report on a vault folder with nothing
// wrong: one line per key file, pack and segment, each named as its content
// says (F-012 to F-015) and found where a reader looks (F-011, F-017), with
// what its header says, in ascending byte order of path, then the summary;
// the outcome is healthy.
// Rules: F-011, F-012, F-013, F-014, F-015, F-017.
// Break it by: in classify, name a pack or segment by the object id of its
// bytes without the last byte (wire.ObjectIDOf(b[:len(b)-1])).
func TestInspectCleanVault(t *testing.T) {
	v := newInspVault(t)
	inspCheck(t, v.root, inspFloor, inspLines(
		v.keyFile+" ok: "+v.keyFacts(0),
		v.segment+" ok: "+v.segmentFacts(),
		v.pack+" ok: "+v.packFacts(),
		"summary: 1 key file, 1 pack, 1 segment; 3 ok; nothing needs attention",
	), OutcomeHealthy)
}

// TestInspectRenamedObjects checks that a file whose name does not fit its
// pattern, as a sync client's conflict copy, a wrong shard folder, upper-case
// hex or a fileGen that differs from the header, is read by content and
// listed as misnamed with the name its content gives, or as an extra copy of
// the file that holds the same object (F-019, F-021). A shard folder whose
// name is not hex is still a shard folder (F-017).
// Rules: F-017, F-019, F-021.
// Break it by: in markCopies, never set copyOf.
func TestInspectRenamedObjects(t *testing.T) {
	v := newInspVault(t)
	keyID := wire.ObjectIDOf(v.keyFileBytes)
	packID := wire.ObjectIDOf(v.packBytes)
	segID := wire.ObjectIDOf(v.segmentBytes)

	conflictKey := "keys/0-" + keyID.String() + " (1).cck"
	otherGen := "keys/5-" + keyID.String() + ".cck"
	conflictPack := "packs/" + packID.Shard() + "/" + packID.String() + " (conflicted copy).ccp"
	wrongShard := "packs/zz/" + packID.String() + ".ccp"
	v.write(conflictKey, v.keyFileBytes)
	v.write(otherGen, v.keyFileBytes)
	v.write(conflictPack, v.packBytes)
	v.write(wrongShard, v.packBytes)

	// The segment's only copy, renamed to upper-case hex.
	upper := "log/" + segID.Shard() + "/" + strings.ToUpper(segID.String()) + ".ccj"
	if upper == v.segment {
		t.Fatal("the segment's id has no letter to put in upper case")
	}
	if err := os.Rename(v.path(v.segment), v.path(upper)); err != nil {
		t.Fatal(err)
	}

	inspExpect(t, v.root, inspFloor, []string{
		strconv.Quote(conflictKey) + " misnamed: an extra copy of " + v.keyFile + "; " + v.keyFacts(0),
		v.keyFile + " ok: " + v.keyFacts(0),
		otherGen + " misnamed: an extra copy of " + v.keyFile + "; " + v.keyFacts(0),
		upper + " misnamed: its content names it " + v.segment + "; " + v.segmentFacts(),
		strconv.Quote(conflictPack) + " misnamed: an extra copy of " + v.pack + "; " + v.packFacts(),
		v.pack + " ok: " + v.packFacts(),
		wrongShard + " misnamed: an extra copy of " + v.pack + "; " + v.packFacts(),
	}, "summary: 3 key files, 3 packs, 1 segment; 2 ok, 5 misnamed; needs attention", OutcomeAttention)
}

// TestInspectNotDelivered checks that a file whose name fits its pattern but
// whose bytes do not hash to it, because it is empty, cut short, has a byte
// flipped or a byte added, is "not delivered yet" (F-018), which is decided
// before its content is looked at (F-161). A misnamed file has no name to
// check, so a flipped magic makes it malformed instead (F-019, F-020).
// Rules: F-018, F-019, F-020, F-161.
// Break it by: in classify, skip the identify step for packs and segments
// (take the id from wire.ObjectIDOf(b) and treat every name as fitting).
func TestInspectNotDelivered(t *testing.T) {
	notHashed := " not delivered yet: its bytes do not hash to its name"
	cases := []struct {
		name   string
		damage func(v *inspVault) (rel, line string)
	}{
		{"empty key file", func(v *inspVault) (string, string) {
			v.write(v.keyFile, nil)
			return v.keyFile, v.keyFile + " not delivered yet: empty"
		}},
		{"truncated pack", func(v *inspVault) (string, string) {
			v.write(v.pack, v.packBytes[:len(v.packBytes)/2])
			return v.pack, v.pack + notHashed
		}},
		{"flipped byte in a segment", func(v *inspVault) (string, string) {
			b := bytes.Clone(v.segmentBytes)
			b[len(b)-1] ^= 0x01
			v.write(v.segment, b)
			return v.segment, v.segment + notHashed
		}},
		{"flipped byte in a key file", func(v *inspVault) (string, string) {
			b := bytes.Clone(v.keyFileBytes)
			b[0] ^= 0x01
			v.write(v.keyFile, b)
			return v.keyFile, v.keyFile + notHashed
		}},
		{"byte appended to a pack", func(v *inspVault) (string, string) {
			v.write(v.pack, append(bytes.Clone(v.packBytes), 'x'))
			return v.pack, v.pack + notHashed
		}},
		{"empty segment", func(v *inspVault) (string, string) {
			v.write(v.segment, nil)
			return v.segment, v.segment + " not delivered yet: empty"
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := newInspVault(t)
			rel, damaged := c.damage(v)
			lines := []string{damaged}
			for _, l := range v.clean() {
				if inspLinePath(l) != rel {
					lines = append(lines, l)
				}
			}
			inspExpect(t, v.root, inspFloor, lines,
				"summary: 1 key file, 1 pack, 1 segment; 2 ok, 1 not delivered yet; needs attention", OutcomeAttention)
		})
	}

	t.Run("flipped magic in misnamed copies", func(t *testing.T) {
		v := newInspVault(t)
		key := bytes.Clone(v.keyFileBytes)
		key[0] ^= 0x01
		pack := bytes.Clone(v.packBytes)
		pack[0] ^= 0x01
		packCopy := path.Dir(v.pack) + "/copy.ccp"
		v.write("keys/copy.cck", key)
		v.write(packCopy, pack)
		inspExpect(t, v.root, inspFloor, append(v.clean(),
			"keys/copy.cck malformed: misnamed; at byte 0: not a key file (magic)",
			packCopy+" malformed: misnamed; at byte 0: not a file of this type (magic)",
		), "summary: 2 key files, 2 packs, 1 segment; 3 ok, 2 malformed; needs attention", OutcomeAttention)
	})
}

// TestInspectTemporaryAndHidden checks that names beginning with ".", which
// readers skip (F-016, F-017), are listed as notes: a temporary file of an
// interrupted write as temporary, anything else as hidden; neither needs
// attention.
// Rules: F-016, F-017.
// Break it by: in inspector.hidden, test the temporary prefix against the
// entry's path instead of its name.
func TestInspectTemporaryAndHidden(t *testing.T) {
	v := newInspVault(t)
	shard := path.Dir(v.pack)
	v.write("keys/.cc-tmp-123", []byte("half a key file"))
	v.write(shard+"/.cc-tmp-456", []byte("half a pack"))
	v.write(".DS_Store", []byte("clutter"))
	v.mkdir(".sync")
	inspExpect(t, v.root, inspFloor, append(v.clean(),
		".DS_Store hidden: a file; readers skip names that begin with a dot",
		".sync/ hidden: a folder; readers skip names that begin with a dot",
		"keys/.cc-tmp-123 temporary: a file left by an interrupted or unfinished write; readers skip it",
		shard+"/.cc-tmp-456 temporary: a file left by an interrupted or unfinished write; readers skip it",
	), "summary: 1 key file, 1 pack, 1 segment; 3 ok, 2 temporary, 2 hidden; nothing needs attention", OutcomeHealthy)
}

// TestInspectStrayEntries checks that everything a reader never considers
// is listed as not part of the layout and needs attention: anything in the
// vault folder but keys/, packs/ and log/ (F-011), a file directly inside
// packs/, and a folder inside keys/ or a shard folder (F-017).
// Rules: F-011, F-017.
// Break it by: in inspector.walkShard, skip sub-folders without an item.
func TestInspectStrayEntries(t *testing.T) {
	v := newInspVault(t)
	packID := wire.ObjectIDOf(v.packBytes)
	segShard := path.Dir(v.segment)
	v.write("notes.txt", []byte("not a vault file"))
	v.mkdir("extra")
	v.write("packs/"+packID.String()+".ccp", v.packBytes)
	v.mkdir("keys/old")
	v.write(segShard+"/sub/inner.ccj", v.segmentBytes)
	inspExpect(t, v.root, inspFloor, append(v.clean(),
		"extra/ not part of the layout: a folder; readers ignore everything but keys/, packs/ and log/",
		"keys/old/ not part of the layout: a folder; readers do not look in folders inside keys/",
		segShard+"/sub/ not part of the layout: a folder; readers do not look in folders inside a shard folder",
		"notes.txt not part of the layout: a file; readers ignore everything but keys/, packs/ and log/",
		"packs/"+packID.String()+".ccp not part of the layout: a file; readers look only in the shard folders inside packs/",
	), "summary: 1 key file, 1 pack, 1 segment; 3 ok, 5 not part of the layout; needs attention", OutcomeAttention)
}

// TestInspectPasswordRefused checks that a key file whose Argon2id numbers
// fail the floor it is read with (F-075) is listed with F-076's reason, as a
// note: "below this version's minimum password-hashing cost" for the test
// numbers at the production floor, and "password-hashing numbers out of
// range" for 17 lanes.
// Scenario: SC-04 (partial).
// Rules: F-075, F-076.
// Break it by: in passwordReason, return the below-floor reason for every
// error.
func TestInspectPasswordRefused(t *testing.T) {
	v := newInspVault(t)
	refused := " password slot refused: %s; the password is not tried on it; "
	summary := "summary: 1 key file, 1 pack, 1 segment; 2 ok, 1 password slot refused; nothing needs attention"
	inspExpect(t, v.root, seal.ProductionFloor(), []string{
		v.keyFile + fmt.Sprintf(refused, "below this version's minimum password-hashing cost") + v.keyFacts(0),
		v.segment + " ok: " + v.segmentFacts(),
		v.pack + " ok: " + v.packFacts(),
	}, summary, OutcomeHealthy)

	// Lanes are the u8 at offset 82 of the key file (format-spec section 4).
	v.remove(v.keyFile)
	b := bytes.Clone(v.keyFileBytes)
	b[82] = 17
	wide := v.putKeyFile(0, b)
	inspExpect(t, v.root, inspFloor, []string{
		wide + fmt.Sprintf(refused, "password-hashing numbers out of range") + strings.Replace(v.keyFacts(0), "1 lane", "17 lanes", 1),
		v.segment + " ok: " + v.segmentFacts(),
		v.pack + " ok: " + v.packFacts(),
	}, summary, OutcomeHealthy)
}

// TestInspectNamesProfile checks that a key file whose names profile id
// differs from this build's is listed with F-055's words, that names can
// render differently on this device and data is not affected, and that this
// needs no attention.
// Rules: F-055.
// Break it by: in vaultFile.item, drop the names profile clause.
func TestInspectNamesProfile(t *testing.T) {
	v := newInspVault(t)
	v.remove(v.keyFile)
	// The names profile id is the u16 at offset 72 of the key file.
	k := v.putKeyFile(0, inspPatch(v.keyFileBytes, 72, names.ProfileID+1))
	inspExpect(t, v.root, inspFloor, []string{
		k + " ok: " + v.keyFacts(0) + fmt.Sprintf("; names profile %d, not this build's %d: names can render differently on this device; data is not affected", names.ProfileID+1, names.ProfileID),
		v.segment + " ok: " + v.segmentFacts(),
		v.pack + " ok: " + v.packFacts(),
	}, "summary: 1 key file, 1 pack, 1 segment; 3 ok; nothing needs attention", OutcomeHealthy)
}

// TestInspectKeyFileCaps checks that the key files a password attempt would
// not try are listed as "not tried" (F-077): beyond 8 files, newest fileGen
// first, and beyond 4 distinct sets of Argon2id numbers, where a file whose
// password slot is refused does not count. Each key file has its own
// password, so format.UnlockWithPassword, given the files in the order
// Inspect uses, opens a file with its password exactly when Inspect lists it
// as tried.
// Scenario: SC-04 (partial).
// Rules: F-077.
// Break it by: in markNotTried, count a file whose password slot is refused
// toward the caps (drop its continue).
func TestInspectKeyFileCaps(t *testing.T) {
	v := newInspVault(t)
	v.remove(v.keyFile)
	const (
		tried    = "ok"
		refused  = "password slot refused: below this version's minimum password-hashing cost; the password is not tried on it"
		setCap   = "not tried: the password is tried with at most 4 sets of password-hashing numbers"
		filesCap = "not tried: the password is tried on at most 8 key files, newest first"
	)
	type keyFile struct {
		gen      uint64
		memory   uint32
		want     string // the line's verdict and the text before the facts
		password string
		rel      string
		b        []byte
	}
	files := []*keyFile{
		{gen: 11, memory: 32, want: refused},
		{gen: 10, memory: 64, want: tried},
		{gen: 9, memory: 72, want: tried},
		{gen: 8, memory: 80, want: tried},
		{gen: 7, memory: 88, want: tried},
		{gen: 6, memory: 96, want: setCap},
		{gen: 5, memory: 64, want: tried},
		{gen: 4, memory: 72, want: tried},
		{gen: 3, memory: 64, want: tried},
		{gen: 2, memory: 64}, // of the two files of fileGen 2, the eighth tried
		{gen: 2, memory: 64}, // and the first not tried
		{gen: 1, memory: 64, want: filesCap},
	}
	for i, f := range files {
		f.password = fmt.Sprintf("password %d", i)
		f.b = v.encodeKeyFile(f.gen, f.password, seal.ArgonParams{MemoryKiB: f.memory, Passes: 1, Lanes: 1}, seal.TestOnlyFloor(32, 1))
		f.rel = v.putKeyFile(f.gen, f.b)
	}
	// Among equal fileGens, the lower object id comes first.
	byID := func(a, b *keyFile) int {
		ia, ib := wire.ObjectIDOf(a.b), wire.ObjectIDOf(b.b)
		return bytes.Compare(ia[:], ib[:])
	}
	first, second := files[9], files[10]
	if byID(first, second) > 0 {
		first, second = second, first
	}
	first.want, second.want = tried, filesCap

	lines := []string{v.segment + " ok: " + v.segmentFacts(), v.pack + " ok: " + v.packFacts()}
	for _, f := range files {
		facts := strings.Replace(v.keyFacts(f.gen), "64 KiB", fmt.Sprintf("%d KiB", f.memory), 1)
		if f.want == tried {
			lines = append(lines, f.rel+" ok: "+facts)
		} else {
			lines = append(lines, f.rel+" "+f.want+"; "+facts)
		}
	}
	inspExpect(t, v.root, inspFloor, lines,
		"summary: 12 key files, 1 pack, 1 segment; 10 ok, 1 password slot refused, 3 not tried; nothing needs attention", OutcomeHealthy)

	// The oracle: the unlock code's own choice of files, given them in the
	// order Inspect sorts a vault's key files before the fileGen sort.
	order := slices.Clone(files)
	slices.SortFunc(order, byID)
	var parsed []*format.KeyFile
	for _, f := range order {
		kf, err := format.ParseKeyFile(f.b, inspFloor)
		if err != nil {
			t.Fatal(err)
		}
		parsed = append(parsed, kf)
	}
	for _, f := range files {
		_, err := format.UnlockWithPassword(parsed, []byte(f.password))
		if opened, listed := err == nil, f.want == tried; opened != listed {
			t.Errorf("%s: UnlockWithPassword opened it: %v; Inspect lists it as tried: %v", f.rel, opened, listed)
		}
	}
}

// TestInspectOtherBuild checks the version fields of the common header
// (F-161 step 3): a file of another format major (F-025), of another format
// minor (F-027, F-028) or whose minReader is above this build's level
// (F-030) is listed as unsupported. The vault is refused, with F-164's
// message, only when every key file is of another minor (F-186); one key
// file of this build, or a key file of another major, whose minor is never
// read, leaves the files listed and the vault needing attention.
// Rules: F-025, F-027, F-028, F-030, F-161, F-186.
// Break it by: in inspector.report, set refused when any key file is of
// another build rather than every one.
func TestInspectOtherBuild(t *testing.T) {
	const (
		otherMinorKey = "unsupported: at byte 6: key file made by a different CloudCrypt build"
		newerReader   = "unsupported: at byte 8: Update CloudCrypt to read this vault."
	)
	t.Run("with a key file of this build", func(t *testing.T) {
		v := newInspVault(t)
		k := v.putKeyFile(0, inspPatch(v.keyFileBytes, 6, 2))
		p := v.put(KindPack, inspPatch(v.packBytes, 6, 2))
		s := v.put(KindSegment, inspPatch(inspPatch(v.segmentBytes, 6, 2), 8, 2))
		inspExpect(t, v.root, inspFloor, append(v.clean(),
			k+" "+otherMinorKey,
			s+" "+newerReader,
			p+" unsupported: at byte 6: made by a different CloudCrypt build (format minor)",
		), "summary: 2 key files, 2 packs, 2 segments; 3 ok, 3 unsupported; needs attention", OutcomeAttention)
	})

	t.Run("every key file of another minor", func(t *testing.T) {
		v := newInspVault(t)
		v.remove(v.keyFile)
		k1 := v.putKeyFile(0, inspPatch(v.keyFileBytes, 6, 2))
		k2 := v.putKeyFile(0, inspPatch(inspPatch(v.keyFileBytes, 6, 2), 8, 2))
		inspExpect(t, v.root, inspFloor, []string{
			k1 + " " + otherMinorKey,
			k2 + " " + newerReader,
			v.segment + " ok: " + v.segmentFacts(),
			v.pack + " ok: " + v.packFacts(),
		}, "summary: 2 key files, 1 pack, 1 segment; 2 ok, 2 unsupported; This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.", OutcomeTooOld)
	})

	t.Run("a key file of another major", func(t *testing.T) {
		v := newInspVault(t)
		v.remove(v.keyFile)
		k := v.putKeyFile(0, inspPatch(v.keyFileBytes, 4, 1))
		inspExpect(t, v.root, inspFloor, []string{
			k + " unsupported: at byte 4: unsupported format major",
			v.segment + " ok: " + v.segmentFacts(),
			v.pack + " ok: " + v.packFacts(),
		}, "summary: 1 key file, 1 pack, 1 segment; 2 ok, 1 unsupported; needs attention", OutcomeAttention)
	})
}

// TestInspectTooLarge checks that a file over its type's cap is "too large"
// from its size alone, before its name or bytes are checked (F-007, F-161):
// a key file over 4 MiB (F-086), a pack over 32 MiB (F-098) and a segment
// over 16 MiB and 42 bytes (F-117).
// Rules: F-007, F-086, F-098, F-117, F-161.
// Break it by: in capOf, return format.PackMaxSize for every kind.
func TestInspectTooLarge(t *testing.T) {
	v := newInspVault(t)
	hash := strings.Repeat("ab", 16)
	for rel, size := range map[string]int64{
		"keys/1-" + hash + ".cck":   format.KeyFileMaxSize + 1,
		"packs/ab/" + hash + ".ccp": format.PackMaxSize + 1,
		"log/ab/" + hash + ".ccj":   format.SegmentMaxSize + 1,
	} {
		v.write(rel, nil)
		if err := os.Truncate(v.path(rel), size); err != nil {
			t.Fatal(err)
		}
	}
	inspExpect(t, v.root, inspFloor, append(v.clean(),
		"keys/1-"+hash+".cck too large: more than the 4194304 bytes a key file may hold",
		"log/ab/"+hash+".ccj too large: more than the 16777258 bytes a segment may hold",
		"packs/ab/"+hash+".ccp too large: more than the 33554432 bytes a pack may hold",
	), "summary: 2 key files, 2 packs, 2 segments; 3 ok, 3 too large; needs attention", OutcomeAttention)
}

// TestInspectNoKeyFile checks that a vault folder with no key file needs
// attention, since a vault keeps at least one in keys/ (F-011, F-015), and
// that a vault folder that does not exist, or is a file, is an error, not a
// report.
// Rules: F-011, F-015.
// Break it by: in inspector.walkVault, add the "no key file" item only when
// there is no keys entry.
func TestInspectNoKeyFile(t *testing.T) {
	const noKey = "keys/ no key file: a vault keeps at least one key file here; it may not be delivered yet"
	root := t.TempDir()
	inspCheck(t, root, inspFloor, inspLines(noKey,
		"summary: 0 key files, 0 packs, 0 segments; 1 no key file; needs attention",
	), OutcomeAttention)

	if err := os.Mkdir(filepath.Join(root, "keys"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "keys", ".DS_Store"), nil, 0o644); err != nil {
		t.Fatal(err)
	}
	inspCheck(t, root, inspFloor, inspLines(noKey,
		"keys/.DS_Store hidden: a file; readers skip names that begin with a dot",
		"summary: 0 key files, 0 packs, 0 segments; 1 no key file, 1 hidden; needs attention",
	), OutcomeAttention)

	if _, err := Inspect(context.Background(), filepath.Join(root, "missing"), inspFloor); err == nil {
		t.Error("Inspect of a folder that does not exist: no error")
	}
	file := filepath.Join(root, "file")
	if err := os.WriteFile(file, nil, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Inspect(context.Background(), file, inspFloor); err == nil {
		t.Error("Inspect of a file: no error")
	}
}

// TestInspectQuotesNames checks that a name a reader reads by content
// (F-019) is printed in quotes, with every character that is not printable
// escaped, such as a right-to-left override or a zero-width space, so a
// hostile name can neither drive the terminal nor pass for another name,
// and that no line of the report holds such a character.
// Rules: F-019.
// Break it by: in quotePath, return the path unchanged.
func TestInspectQuotesNames(t *testing.T) {
	v := newInspVault(t)
	shard := path.Dir(v.pack)
	lines := v.clean()
	for _, n := range []string{"evil\u202eptc.ccp", "zero\u200bwidth.ccp", "caf\u00e9.ccp", "two  spaces.ccp"} {
		v.write(shard+"/"+n, v.packBytes)
		lines = append(lines, strconv.Quote(shard+"/"+n)+" misnamed: an extra copy of "+v.pack+"; "+v.packFacts())
	}
	inspExpect(t, v.root, inspFloor, lines, "summary: 1 key file, 5 packs, 1 segment; 3 ok, 4 misnamed; needs attention", OutcomeAttention)
	got, _ := inspRun(t, v.root, inspFloor)
	for _, want := range []string{`/evil\u202eptc.ccp"`, `/zero\u200bwidth.ccp"`} {
		if !strings.Contains(got, want) {
			t.Errorf("the report does not escape a name as %s:\n%s", want, got)
		}
	}
	inspPrintable(t, got)
}

// inspPrintable fails t if a line of the report is not UTF-8 or holds a
// character that is not printable.
func inspPrintable(t *testing.T, report string) {
	t.Helper()
	for _, line := range strings.Split(strings.TrimSuffix(report, "\n"), "\n") {
		if !utf8.ValidString(line) {
			t.Errorf("line %q is not UTF-8", line)
		}
		for i, r := range line {
			if !strconv.IsPrint(r) {
				t.Errorf("line %q holds %U at byte %d", line, r, i)
			}
		}
	}
}

// inspSnapshot describes every entry under root without following a link:
// its type and permissions, size and modification time, and for a regular
// file a hash of its bytes, for a link its target.
func inspSnapshot(t *testing.T, root string) map[string]string {
	t.Helper()
	snap := map[string]string{}
	err := filepath.WalkDir(root, func(p string, _ fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		fi, err := os.Lstat(p)
		if err != nil {
			return err
		}
		desc := fmt.Sprintf("%v %d %d", fi.Mode(), fi.Size(), fi.ModTime().UnixNano())
		switch {
		case fi.Mode().IsRegular():
			b, err := os.ReadFile(p)
			if err != nil {
				return err
			}
			desc += fmt.Sprintf(" %x", sha256.Sum256(b))
		case fi.Mode()&fs.ModeSymlink != 0:
			target, err := os.Readlink(p)
			if err != nil {
				return err
			}
			desc += " -> " + target
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		snap[filepath.ToSlash(rel)] = desc
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return snap
}

// inspSameSnapshot fails t if two snapshots differ.
func inspSameSnapshot(t *testing.T, before, after map[string]string) {
	t.Helper()
	for p, b := range before {
		if a, ok := after[p]; !ok {
			t.Errorf("%s is gone", p)
		} else if a != b {
			t.Errorf("%s changed: %s, then %s", p, b, a)
		}
	}
	for p := range after {
		if _, ok := before[p]; !ok {
			t.Errorf("%s appeared", p)
		}
	}
}

// TestInspectNeverWrites checks that Inspect changes nothing in the vault
// folder (F-011, F-022): every entry's bytes, size, permissions and
// modification time, and the set of entries, are the same after it ran on
// a vault folder that holds an entry of most kinds it reports.
// Rules: F-011, F-022.
// Break it by: in readRegular, open the file with os.O_RDWR|os.O_TRUNC.
func TestInspectNeverWrites(t *testing.T) {
	v := newInspVault(t)
	v.write(path.Dir(v.pack)+"/copy (1).ccp", v.packBytes)
	v.write(v.segment, v.segmentBytes[:10])
	v.write("keys/.cc-tmp-1", []byte("half"))
	v.write("notes.txt", []byte("stray"))
	v.mkdir("keys/old")
	if err := os.Chmod(v.path(v.keyFile), 0o444); err != nil {
		t.Fatal(err)
	}
	before := inspSnapshot(t, v.root)
	inspRun(t, v.root, inspFloor)
	inspRun(t, v.root, seal.ProductionFloor())
	inspSameSnapshot(t, before, inspSnapshot(t, v.root))
}

// inspNewInspector returns an inspector of the vault folder at root, with
// the vault folder open, and a function that closes it.
func inspNewInspector(t *testing.T, root string) (*inspector, func()) {
	t.Helper()
	vault, err := os.OpenRoot(root)
	if err != nil {
		t.Fatal(err)
	}
	return &inspector{ctx: context.Background(), floor: inspFloor, vault: vault}, func() { vault.Close() }
}

// inspPadKeyFile returns a copy of the key file b, a vault's first key
// file with no feature, grown to exactly size bytes by a block of an
// unknown optional type (0x06) just before its keycheck block, which a
// reader skips (F-038, F-057). Its keycheck no longer authenticates, which
// doctor, which holds no key, cannot see.
func inspPadKeyFile(tb testing.TB, b []byte, size int) []byte {
	tb.Helper()
	const keycheck = 1 + 4 + 32 + seal.Overhead
	pad := size - len(b) - 5
	if pad < 0 || b[len(b)-keycheck] != 0x05 {
		tb.Fatalf("cannot grow a key file of %d bytes to %d", len(b), size)
	}
	out := slices.Clone(b[:len(b)-keycheck])
	out = append(out, 0x06)
	out = binary.BigEndian.AppendUint32(out, uint32(pad))
	out = append(out, make([]byte, pad)...)
	return append(out, b[len(b)-keycheck:]...)
}

// TestInspectKeepsNoFileBytes checks that doctor keeps, of each key file
// it has read, only what its report shows, never the file's bytes (F-196):
// sixteen key files of 4 MiB each (F-086), each read and classified as
// Inspect does, leave far less than one of them in memory.
// Rules: F-086, F-196.
// Break it by: in vaultFile.classifyKeyFile, keep the *format.KeyFile that
// ParseKeyFile returns, which holds a copy of the whole file.
func TestInspectKeepsNoFileBytes(t *testing.T) {
	v := newInspVault(t)
	b := inspPadKeyFile(t, v.keyFileBytes, format.KeyFileMaxSize)
	rel := "keys/0-" + wire.ObjectIDOf(b).String() + ".cck"
	if f := classify(KindKey, rel, b, inspFloor); f.err != nil {
		t.Fatalf("the padded key file is refused: %v", f.err)
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	base := m.HeapAlloc
	files := make([]*vaultFile, 16)
	for i := range files {
		files[i] = classify(KindKey, rel, b, inspFloor)
	}
	runtime.GC()
	runtime.ReadMemStats(&m)
	runtime.KeepAlive(files)
	const limit = 4 << 20
	if m.HeapAlloc > base && m.HeapAlloc-base > limit {
		t.Errorf("after reading %d key files of %d bytes, doctor holds %d more bytes, want at most %d", len(files), len(b), m.HeapAlloc-base, limit)
	}
}

// TestInspectRunsNoArgon2id checks that doctor never derives a key
// (F-074): it reads key files only as far as step 3, so key files whose
// in-range Argon2id numbers would each cost 256 MiB of memory cost it
// nothing. It measures the memory Inspect allocates, which one Argon2id
// derivation of these numbers alone would pass.
// Rules: F-074.
// Break it by: in vaultFile.classifyKeyFile, call kf.UnlockPassword with
// any password after ParseKeyFile.
func TestInspectRunsNoArgon2id(t *testing.T) {
	v := newInspVault(t)
	v.remove(v.keyFile)
	floor := seal.ProductionFloor()
	var lines []string
	for gen, passes := range []uint32{3, 4} {
		b := v.encodeKeyFile(uint64(gen), "a password", inspArgon, inspFloor)
		binary.BigEndian.PutUint32(b[74:], 256<<10) // memory, in KiB (F-075)
		binary.BigEndian.PutUint32(b[78:], passes)
		rel := v.putKeyFile(uint64(gen), b)
		facts := strings.Replace(v.keyFacts(uint64(gen)), "64 KiB, 1 pass", fmt.Sprintf("262144 KiB, %d passes", passes), 1)
		lines = append(lines, rel+" ok: "+facts)
	}
	var m runtime.MemStats
	runtime.GC()
	runtime.ReadMemStats(&m)
	before := m.TotalAlloc
	got, outcome := inspRun(t, v.root, floor)
	runtime.ReadMemStats(&m)
	const limit = 64 << 20 // one derivation of these numbers takes 256 MiB
	if allocated := m.TotalAlloc - before; allocated > limit {
		t.Errorf("Inspect allocated %d bytes, want at most %d: it derives a key", allocated, limit)
	}
	want := inspSorted(append(lines, v.segment+" ok: "+v.segmentFacts(), v.pack+" ok: "+v.packFacts()),
		"summary: 2 key files, 1 pack, 1 segment; 4 ok; nothing needs attention")
	if got != want || outcome != OutcomeHealthy {
		t.Errorf("report (outcome %d):\n%s\nwant (healthy):\n%s", outcome, got, want)
	}
}

// TestInspectExactlyAtCap checks F-007's two boundaries: a file of exactly
// its type's cap is read, not refused as too large (F-086, F-098, F-117),
// and a file that grows past its cap after doctor looked at its size is
// refused as too large, since doctor reads at most the cap and one byte.
// Rules: F-007, F-086, F-098, F-117.
// Break it by: in readRegular, call wire.ReadCapped with limit-1.
func TestInspectExactlyAtCap(t *testing.T) {
	v := newInspVault(t)
	hash := strings.Repeat("cd", 16)
	lines := v.clean()
	for _, f := range []struct {
		rel  string
		size int64
	}{
		{"keys/1-" + hash + ".cck", format.KeyFileMaxSize},
		{"packs/cd/" + hash + ".ccp", format.PackMaxSize},
		{"log/cd/" + hash + ".ccj", format.SegmentMaxSize},
	} {
		v.write(f.rel, nil)
		if err := os.Truncate(v.path(f.rel), f.size); err != nil {
			t.Fatal(err)
		}
		lines = append(lines, f.rel+" not delivered yet: its bytes do not hash to its name")
	}
	inspExpect(t, v.root, inspFloor, lines,
		"summary: 2 key files, 2 packs, 2 segments; 3 ok, 3 not delivered yet; needs attention", OutcomeAttention)

	// A key file of exactly the cap grows by one byte between doctor's look
	// at its size and its read.
	grown := "keys/2-" + hash + ".cck"
	v.write(grown, make([]byte, format.KeyFileMaxSize))
	fi, err := os.Lstat(v.path(grown))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(v.path(grown), make([]byte, format.KeyFileMaxSize+1), 0o644); err != nil {
		t.Fatal(err)
	}
	in, done := inspNewInspector(t, v.root)
	defer done()
	in.readFile(grown, fi, KindKey)
	r := in.report()
	if len(r.items) != 1 || r.items[0].verdict != vTooLarge {
		t.Errorf("a key file grown past its cap during the read: items %+v, want one too large", r.items)
	}
}

// TestInspectFolderRemovedMeanwhile checks that a folder removed after its
// parent was listed and before doctor opened it reads as empty, as a file
// removed meanwhile is skipped (F-017): a sync client may remove an empty
// shard folder at any time, and that is not something doctor could not
// read.
// Rules: F-017.
// Break it by: in inspector.openFolder, drop the case for fs.ErrNotExist,
// so the removed folder is an item that could not be read.
func TestInspectFolderRemovedMeanwhile(t *testing.T) {
	v := newInspVault(t)
	v.mkdir("packs/zz")
	fi, err := os.Lstat(v.path("packs/zz"))
	if err != nil {
		t.Fatal(err)
	}
	v.remove("packs/zz")
	in, done := inspNewInspector(t, v.root)
	defer done()
	names, ok := in.openFolder("packs/zz", fi)
	if !ok || len(names) != 0 || len(in.items) != 0 {
		t.Errorf("openFolder of a removed folder: names %q, ok %v, items %+v; want it read as empty, with no item", names, ok, in.items)
	}
}

// TestInspectKeyFileCapsPerObjectAndVault checks two choices of the caps
// of F-077 that doctor makes: copies of one object count once (F-021),
// and each vault's key files are counted apart, so neither an extra copy
// of a tried key file nor a key file of another vault with a higher
// fileGen pushes one of the vault's own files out of the 8 tried.
// Rules: F-021, F-077.
// Break it by: in markNotTried, put every key file in one group, whatever
// its vault id.
func TestInspectKeyFileCapsPerObjectAndVault(t *testing.T) {
	v := newInspVault(t)
	v.remove(v.keyFile)
	lines := []string{v.segment + " ok: " + v.segmentFacts(), v.pack + " ok: " + v.packFacts()}
	var newest string
	var newestBytes []byte
	for gen := uint64(9); gen >= 1; gen-- {
		b := v.encodeKeyFile(gen, "a password", inspArgon, inspFloor)
		rel := v.putKeyFile(gen, b)
		if gen == 9 {
			newest, newestBytes = rel, b
		}
		if gen == 1 {
			lines = append(lines, rel+" not tried: the password is tried on at most 8 key files, newest first; "+v.keyFacts(gen))
			continue
		}
		lines = append(lines, rel+" ok: "+v.keyFacts(gen))
	}
	v.write("keys/copy.cck", newestBytes)
	lines = append(lines, "keys/copy.cck misnamed: an extra copy of "+newest+"; "+v.keyFacts(9))

	// A key file of another vault: doctor holds no key, so a vault id
	// written into a copy of the header stands for one.
	ob := v.encodeKeyFile(20, "another password", inspArgon, inspFloor)
	otherVault := bytes.Repeat([]byte{0x11}, seal.IDSize)
	copy(ob[12:28], otherVault)
	orel := v.putKeyFile(20, ob)
	lines = append(lines, orel+" ok: "+strings.Replace(v.keyFacts(20), fmt.Sprintf("%x", v.vaultID), fmt.Sprintf("%x", otherVault), 1))

	inspExpect(t, v.root, inspFloor, lines,
		"summary: 11 key files, 1 pack, 1 segment; 11 ok, 1 misnamed, 1 not tried; needs attention", OutcomeAttention)
}
