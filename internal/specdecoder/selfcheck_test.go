// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package specdecoder_test

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"golang.org/x/crypto/chacha20poly1305"
)

// TestLabelsFromSpec checks every HKDF label and associated-data label the
// decoder uses against its row in the tables of F-041 and F-048 in
// docs/format-spec.md, and that no associated-data label the specification
// names is a prefix of another (F-049).
// Rules: F-041, F-048, F-049.
// Break it by: change adFrame in decoder_test.go to "cc0/ad/frames".
func TestLabelsFromSpec(t *testing.T) {
	spec, err := os.ReadFile(filepath.Join("..", "..", "docs", "format-spec.md"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(string(spec), "\n")
	for _, row := range []struct{ start, label string }{
		{"| pack key |", labelPack},
		{"| footer key |", labelFooter},
		{"| log key |", labelLog},
		{"| history key |", labelHistory},
		{"| keycheck key |", labelKeycheck},
		{"| cutoff key |", labelCutoff},
		{"| chunk-id key |", labelChunkID},
		{"| recovery wrapping key |", labelRecovery},
		{"| password slot |", adPassword},
		{"| recovery slot |", adRecovery},
		{"| `history` block |", adHistory},
		{"| `cutoff` block |", adCutoff},
		{"| `keycheck` block |", adKeycheck},
		{"| pack frame |", adFrame},
		{"| pack footer |", adFooter},
		{"| segment block |", adSegment},
	} {
		var found []string
		for _, line := range lines {
			if strings.HasPrefix(line, row.start) {
				found = append(found, line)
			}
		}
		if len(found) != 1 || !strings.Contains(found[0], "`"+row.label+"`") {
			t.Errorf("the specification's row %q does not name %q: %q", row.start, row.label, found)
		}
	}
	var labels []string
	for rest := string(spec); ; {
		_, after, ok := strings.Cut(rest, "`cc0/ad/")
		if !ok {
			break
		}
		label, tail, _ := strings.Cut(after, "`")
		labels, rest = append(labels, "cc0/ad/"+label), tail
	}
	if len(labels) < 8 {
		t.Errorf("found %d associated-data labels in the specification, want at least the 8 of F-048", len(labels))
	}
	for _, a := range labels {
		for _, b := range labels {
			if a != b && strings.HasPrefix(b, a) {
				t.Errorf("associated-data label %q is a prefix of %q (F-049)", a, b)
			}
		}
	}
}

// TestPrimitives checks the decoder's building blocks against the
// specification's text: HKDF's empty salt (F-040), the sealed layout and
// its 40 extra bytes (F-046), one error for every failed authentication
// (F-009), and the minimal varint of at most 9 bytes (F-002 to F-004).
// Rules: F-002, F-003, F-004, F-009, F-040, F-046.
// Break it by: drop the minimality check from reader.varint (F-003).
func TestPrimitives(t *testing.T) {
	secret, salt := bytes.Repeat([]byte{7}, 32), []byte("a 16-byte salt!!")
	got, err := derive(secret, nil, labelChunkID)
	want, err2 := hkdf.Key(sha256.New, secret, make([]byte, 32), "cc0/chunkid", 32)
	if err != nil || err2 != nil || !bytes.Equal(got, want) {
		t.Errorf("an empty salt does not derive as 32 zero bytes (F-040): %v, %v", err, err2)
	}

	key, err := derive(secret, salt, labelLog)
	if err != nil {
		t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		t.Fatal(err)
	}
	nonce := bytes.Repeat([]byte{1}, 24)
	sealed := aead.Seal(nonce, nonce, []byte("plain"), []byte("ad"))
	if len(sealed) != len("plain")+40 {
		t.Errorf("a sealed value of %d bytes, want 45 (F-046)", len(sealed))
	}
	if plain, err := openSealed(secret, salt, labelLog, sealed, []byte("ad")); err != nil || string(plain) != "plain" {
		t.Errorf("openSealed = %q, %v; want the plaintext (F-046)", plain, err)
	}
	for _, at := range []int{0, 24, len(sealed) - 1, -1} { // the nonce, the ciphertext, the tag, the associated data
		bad, ad := bytes.Clone(sealed), []byte("ad")
		if at < 0 {
			ad = []byte("AD")
		} else {
			bad[at] ^= 1
		}
		if _, err := openSealed(secret, salt, labelLog, bad, ad); !errors.Is(err, errNotAuthentic) {
			t.Errorf("a change at %d gives %v, want the one not-authentic error (F-009)", at, err)
		}
	}

	for _, c := range []struct {
		in   []byte
		want uint64
		ok   bool
	}{
		{[]byte{0x00}, 0, true},
		{[]byte{0x7f}, 127, true},
		{[]byte{0x80, 0x01}, 128, true},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f}, 1<<63 - 1, true},
		// Not minimal (F-003); ten bytes long, and past the end (F-004).
		{[]byte{0x80, 0x00}, 0, false},
		{[]byte{0x81, 0x80, 0x00}, 0, false},
		{[]byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01}, 0, false},
		{[]byte{0x80}, 0, false},
	} {
		r := &reader{b: c.in}
		v := r.varint()
		if (r.err == nil) != c.ok || (c.ok && (v != c.want || len(r.b) != 0)) {
			t.Errorf("varint % x = %d, %v; want %d, ok %v", c.in, v, r.err, c.want, c.ok)
		}
	}
}

// TestSyntheticVault builds a small vault from the specification's layouts
// and checks the decoder's listing against one written from the records the
// test built: three keys, each older one retired by a cutoff block, the
// newest key file holding two cutoff blocks (one copied from the file
// before, sealed under an older key) and an unknown optional block; a pack
// of two chunks; two segments with every defined record kind, an unknown
// optional kind and field, lists of several entries, and chunk-list entries
// of all three locations. Only the newest key's recovery key is given, so
// the older key files, the pack and both segments open only through history
// blocks. A second copy of a segment, a temporary file and a file outside
// the shard folders change nothing; a segment found only under a misnamed
// copy is still read; the oldest key's recovery key alone leaves key files
// locked; and a segment whose bytes no longer hash to its name is not
// delivered. The builder shares the decoder's labels and primitives, so
// this checks the decoder's code; the golden vaults check its reading of
// the specification.
// Rules: F-016, F-017, F-018, F-019, F-021, F-038, F-064, F-067, F-079, F-103, F-126, F-169, F-176, F-180.
// Break it by: make authenticate put only the file's own key into ring, not its history's keys, so the older key files stay locked.
func TestSyntheticVault(t *testing.T) {
	v := &vaultBuilder{t: t, dir: t.TempDir()}
	vaultID, idA, idB, idC := v.random(16), v.random(16), v.random(16), v.random(16)
	keyA, keyB, keyC := v.random(32), v.random(32), v.random(32)
	recoveryA, recoveryB, recoveryC := v.random(32), v.random(32), v.random(32)
	tag1, tag2, tag3 := v.random(16), v.random(16), v.random(16)
	root, folder, file, other, empty := make([]byte, 16), v.random(16), v.random(16), v.random(16), v.random(16)
	now := be64(1_700_000_000_000_000_000)

	one, two := []byte("the first chunk in a pack"), []byte("the second chunk in a pack")
	inline, inline2 := []byte("an inline chunk"), []byte("another inline chunk")
	idOne, idTwo := v.chunkID(keyA, one), v.chunkID(keyA, two)
	idInline, idInline2 := v.chunkID(keyA, inline), v.chunkID(keyA, inline2)
	pack := v.pack(idA, keyA, one, two)
	v.put("packs", pack, 0)

	first := []rec{
		{0x01, []fld{{0x01, folder}, {0x02, root}, {0x03, []byte("docs")}, {0x04, []byte{2}}, {0x06, now}, {0x0a, now}}},
		{0x01, []fld{{0x01, file}, {0x02, folder}, {0x03, []byte("a.txt")}, {0x04, []byte{1}},
			{0x05, uvarint(len(one) + len(inline) + len(inline2))}, {0x06, now}, {0x07, []byte{0}},
			{0x08, cat(inPack(idOne, sum(pack)[:16], headerLen, len(one)),
				[]byte{2}, idInline, uvarint(len(inline)), []byte{2}, idInline2, uvarint(len(inline2)))},
			{0x0a, now}}},
		{0x07, []fld{{0x01, []byte("opaque to this draft")}}},
		{0x85, []fld{{0x0c, be16(1)}}},
	}
	seg1 := v.segment(idA, keyA, tag1, 1, make([]byte, 32), nil, [][]byte{inline, inline2}, first)
	seg1ID := v.put("log", seg1, 0)

	move := rec{0x02, []fld{{0x01, file}, {0x02, folder}, {0x03, []byte("b.txt")}, {0x09, first[1].version()}, {0x0a, now}}}
	second := []rec{
		move,
		{0x01, []fld{{0x01, other}, {0x02, root}, {0x03, []byte("c")}, {0x04, []byte{1}},
			{0x05, uvarint(len(inline) + len(two))}, {0x06, now}, {0x07, []byte{1}},
			{0x08, cat([]byte{3}, idInline, sum(seg1)[:16], uvarint(len(inline)),
				inPack(idTwo, sum(pack)[:16], headerLen+len(one)+overhead, len(two)))},
			{0x0a, now}, {0x7f, []byte("an unknown optional field")}}},
		{0x03, []fld{{0x01, folder}, {0x09, cat(sorted(first[0].version(), first[3].version())...)}, {0x0a, now}}},
		{0x04, []fld{{0x01, file}, {0x0a, now}, {0x0b, move.version()}}},
		{0x01, []fld{{0x01, empty}, {0x02, root}, {0x03, []byte("empty")}, {0x04, []byte{1}},
			{0x05, uvarint(0)}, {0x06, now}, {0x07, []byte{0}}, {0x08, nil}, {0x0a, now}}},
	}
	seen := cat(sorted(cat(tag2, be64(3)), cat(tag3, be64(1)))...)
	seg2 := v.segment(idB, keyB, tag1, 2, sum(seg1), seen, nil, second)
	seg2ID := v.put("log", seg2, 0)

	retireA := v.cutoff(vaultID, idB, keyB, idA, cat(tag1, be32(1), be64(1), sum(seg1)))
	retireAB := v.cutoff(vaultID, idC, keyC, cat(sorted(idA, idB)...),
		sorted(cat(tag1, be32(2), be64(2), sum(seg2)), cat(tag2, be32(3), be64(3), make([]byte, 32)))...)
	v.put("keys", v.keyFile(vaultID, idA, keyA, recoveryA, 0, 1, nil, nil), 0)
	v.put("keys", v.keyFile(vaultID, idB, keyB, recoveryB, 1, 2, cat(idA, be32(1), keyA), nil, retireA), 1)
	v.put("keys", v.keyFile(vaultID, idC, keyC, recoveryC, 2, 3, cat(idA, be32(1), keyA, idB, be32(2), keyB),
		[]byte{0x06, 0, 0, 0, 2, 0xee, 0xee}, retireA, retireAB), 2)

	// A segment of another device with sequence number 12 and 11 records,
	// so the listing shows a sequence number and a record index of 10 or
	// more, which decimal and hexadecimal write differently (F-180).
	var third []rec
	for i := range 11 {
		third = append(third, rec{0x01, []fld{{0x01, v.random(16)}, {0x02, root}, {0x03, []byte(fmt.Sprintf("folder %d", i))}, {0x04, []byte{2}}, {0x06, now}, {0x0a, now}}})
	}
	seg3ID := v.put("log", v.segment(idC, keyC, tag2, 12, v.random(32), nil, nil, third), 0)

	want := []string{
		fmt.Sprintf("segment %s %x 1", seg1ID, tag1),
		fmt.Sprintf("segment %s %x 2", seg2ID, tag1),
		fmt.Sprintf("segment %s %x 12", seg3ID, tag2),
		fmt.Sprintf("chunk %x %d %x", idOne, len(one), sum(one)),
		fmt.Sprintf("chunk %x %d %x", idTwo, len(two), sum(two)),
		fmt.Sprintf("chunk %x %d %x", idInline, len(inline), sum(inline)),
		fmt.Sprintf("chunk %x %d %x", idInline2, len(inline2), sum(inline2)),
	}
	want = append(append(append(want, listed(seg1ID, first)...), listed(seg2ID, second)...), listed(seg3ID, third)...)
	slices.Sort(want)
	wantText := strings.Join(want, "\n") + "\n"
	check := func(what string) {
		got, err := readVault(v.dir, [][]byte{recoveryC})
		if err != nil || string(got) != wantText {
			t.Errorf("%s: %v; the listing differs (- want, + got):\n%s", what, err, lineDiff([]byte(wantText), got))
		}
	}
	check("the built vault")

	v.write("log/zz/"+seg2ID+" (conflict copy).ccj", seg2)
	v.write("log/"+seg1ID[:2]+"/.cc-tmp-1", []byte("half written"))
	v.write("packs/stray.ccp", []byte("not in a shard folder"))
	check("with a second copy of a segment, a temporary file and a stray file (F-016, F-017, F-021)")
	if err := os.Remove(filepath.Join(v.dir, "log", seg2ID[:2], seg2ID+".ccj")); err != nil {
		t.Fatal(err)
	}
	check("with the segment only under a misnamed copy (F-019)")

	if _, err := readVault(v.dir, [][]byte{recoveryA}); err == nil || !strings.Contains(err.Error(), "no recovery key") {
		t.Errorf("with only the oldest key's recovery key: %v, want the newer key files left locked", err)
	}

	seg1[len(seg1)-1] ^= 1
	v.write("log/"+seg1ID[:2]+"/"+seg1ID+".ccj", seg1)
	if _, err := readVault(v.dir, [][]byte{recoveryC}); err == nil || !strings.Contains(err.Error(), "F-018") {
		t.Errorf("with changed bytes under a fitting name: %v, want not delivered (F-018)", err)
	}
}

// rec is a record the test builds: its kind byte and its fields in order.
type rec struct {
	kind   byte
	fields []fld
}

// fld is one field of a record the test builds.
type fld struct {
	tag   byte
	value []byte
}

// encode writes the record: kind byte, varint body length, body (F-118,
// F-120).
func (r rec) encode() []byte {
	var body []byte
	for _, f := range r.fields {
		body = cat(body, []byte{f.tag}, uvarint(len(f.value)), f.value)
	}
	return cat([]byte{r.kind}, uvarint(len(body)), body)
}

// version is the record's version id (F-129).
func (r rec) version() []byte { return sum(r.encode()) }

// listed gives the record and field lines of F-180 for records the test
// built; a record of the unknown kind 0x07 has no field lines (F-037).
func listed(segID string, recs []rec) []string {
	var lines []string
	for i, r := range recs {
		lines = append(lines, fmt.Sprintf("record %x %s %d %02x", r.version(), segID, i, r.kind))
		for _, f := range r.fields {
			value := hex.EncodeToString(f.value)
			if value == "" {
				value = "-"
			}
			if r.kind != 0x07 {
				lines = append(lines, fmt.Sprintf("field %x %02x %s", r.version(), f.tag, value))
			}
		}
	}
	return lines
}

// sorted sorts its parts in ascending byte order, as the specification's
// lists of ids, tags and runs are kept.
func sorted(parts ...[]byte) [][]byte {
	slices.SortFunc(parts, bytes.Compare)
	return parts
}

// inPack is a chunk-list entry of location 0x01 (F-126).
func inPack(id, pack []byte, offset, plain int) []byte {
	return cat([]byte{1}, id, pack, uvarint(offset), uvarint(plain+overhead), uvarint(plain))
}

func be16(n int) []byte    { return binary.BigEndian.AppendUint16(nil, uint16(n)) }
func be32(n int) []byte    { return binary.BigEndian.AppendUint32(nil, uint32(n)) }
func be64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }
func uvarint(n int) []byte { return binary.AppendUvarint(nil, uint64(n)) }

// vaultBuilder writes a vault from the specification's layouts. Its bytes
// come from a fixed stream, so every run builds the same vault.
type vaultBuilder struct {
	t   *testing.T
	dir string
	n   uint64
}

func (v *vaultBuilder) random(n int) []byte {
	var out []byte
	for len(out) < n {
		v.n++
		s := sha256.Sum256(binary.BigEndian.AppendUint64([]byte("synthetic vault "), v.n))
		out = append(out, s[:]...)
	}
	return out[:n]
}

func (v *vaultBuilder) chunkID(vaultKey, plain []byte) []byte {
	id, err := chunkID(vaultKey, plain)
	if err != nil {
		v.t.Fatal(err)
	}
	return id
}

// seal seals plain as nonce || ciphertext || tag under a derived key (F-046).
func (v *vaultBuilder) seal(secret, salt []byte, label string, plain, ad []byte) []byte {
	key, err := derive(secret, salt, label)
	if err != nil {
		v.t.Fatal(err)
	}
	aead, err := chacha20poly1305.NewX(key)
	if err != nil {
		v.t.Fatal(err)
	}
	nonce := v.random(24)
	return aead.Seal(nonce, nonce, plain, ad)
}

func (v *vaultBuilder) write(name string, raw []byte) {
	path := filepath.Join(v.dir, filepath.FromSlash(name))
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		v.t.Fatal(err)
	}
	if err := os.WriteFile(path, raw, 0o644); err != nil {
		v.t.Fatal(err)
	}
}

// put writes raw under the name its type's pattern gives it (F-013 to
// F-015) and returns its object id.
func (v *vaultBuilder) put(folder string, raw []byte, fileGen uint64) string {
	id := objectID(raw)
	switch folder {
	case "keys":
		v.write(fmt.Sprintf("keys/%d-%s.cck", fileGen, id), raw)
	case "packs":
		v.write("packs/"+id[:2]+"/"+id+".ccp", raw)
	default:
		v.write("log/"+id[:2]+"/"+id+".ccj", raw)
	}
	return id
}

// keyFile builds a key file (section 4), with extra, already framed blocks
// after its cutoff blocks. Its password slot is random bytes of the right
// size: the decoder never opens it, and this package has no Argon2id.
func (v *vaultBuilder) keyFile(vaultID, keyID, vaultKey, recoveryKey []byte, fileGen uint64, keyGen int, history, extra []byte, cutoffs ...[]byte) []byte {
	salt := v.random(16)
	features := []byte{0, 0}
	if len(cutoffs) > 0 {
		features = cat([]byte{1, 6}, []byte("cutoff"), []byte{0}) // F-034
	}
	h := cat([]byte("CCKY"), be16(0), be16(1), be16(1), be16(1), vaultID, salt, be64(fileGen), keyID,
		be32(keyGen), be16(1), be32(64), be32(1), []byte{1}, features)
	block := func(typ byte, body []byte) []byte { return cat([]byte{typ}, be32(len(body)), body) }
	recoverySalt := v.random(16)
	f := cat(h,
		block(0x01, v.random(88)),
		block(0x02, cat(recoverySalt, v.seal(recoveryKey, recoverySalt, labelRecovery, vaultKey,
			cat([]byte(adRecovery), sum(h[0:4], h[4:6], h[12:28], h[52:68]))))),
		block(0x03, v.seal(vaultKey, salt, labelHistory, cat(be16(len(history)/52), history), cat([]byte(adHistory), sum(h)))))
	slices.SortFunc(cutoffs, func(a, b []byte) int { return bytes.Compare(sum(a), sum(b)) }) // F-169
	for _, c := range cutoffs {
		f = cat(f, block(0x84, c))
	}
	f = cat(f, extra)
	return cat(f, block(0x05, v.seal(vaultKey, salt, labelKeycheck, cat(vaultID, keyID), cat([]byte(adKeycheck), sum(f)))))
}

// cutoff builds a cutoff block's body (F-066): retired key ids of 16 bytes
// each, then runs of 60 bytes each.
func (v *vaultBuilder) cutoff(vaultID, sealingID, sealingKey, retired []byte, runs ...[]byte) []byte {
	salt := v.random(16)
	plain := cat(be16(len(retired)/16), retired, be32(len(runs)), cat(runs...))
	return cat(sealingID, salt, v.seal(sealingKey, salt, labelCutoff, plain, cat([]byte(adCutoff), vaultID, sealingID)))
}

// pack builds a pack (section 5) of the given chunks.
func (v *vaultBuilder) pack(keyID, vaultKey []byte, chunks ...[]byte) []byte {
	ids := make([][]byte, len(chunks))
	for i, c := range chunks {
		ids[i] = v.chunkID(vaultKey, c)
	}
	return v.packWithIDs(keyID, vaultKey, chunks, ids)
}

// packWithIDs builds a pack of the given chunks whose footer and frames
// name each chunk by the id given for it, right or not.
func (v *vaultBuilder) packWithIDs(keyID, vaultKey []byte, chunks, ids [][]byte) []byte {
	salt := v.random(16)
	head := cat([]byte("CCPK"), be16(0), be16(1), be16(1), keyID, salt)
	p, footer := head, be32(len(chunks))
	for i, c := range chunks {
		id := ids[i]
		frame := v.seal(vaultKey, salt, labelPack, c, cat([]byte(adFrame), id))
		footer = cat(footer, id, be64(uint64(len(p))), be32(len(frame)), be32(len(c)))
		p = cat(p, frame)
	}
	sealed := v.seal(vaultKey, salt, labelFooter, footer, cat([]byte(adFooter), sum(head)))
	return cat(p, sealed, be32(len(sealed)))
}

// segment builds a segment (section 6).
func (v *vaultBuilder) segment(keyID, vaultKey, tag []byte, seq uint64, prev, seen []byte, inline [][]byte, recs []rec) []byte {
	ids := make([][]byte, len(inline))
	for i, c := range inline {
		ids[i] = v.chunkID(vaultKey, c)
	}
	return v.segmentWithIDs(keyID, vaultKey, tag, seq, prev, seen, inline, ids, recs)
}

// segmentWithIDs builds a segment whose inline chunk table names each
// inline chunk by the id given for it, right or not.
func (v *vaultBuilder) segmentWithIDs(keyID, vaultKey, tag []byte, seq uint64, prev, seen []byte, inline, ids [][]byte, recs []rec) []byte {
	salt := v.random(16)
	head := cat([]byte("CCLG"), be16(0), be16(1), be16(1), keyID, salt)
	body := cat(be16(1), tag, be64(seq), prev, be64(1_700_000_000_000_000_000), []byte{4}, []byte("test"),
		be16(len(seen)/24), seen, be16(len(inline)))
	for i, c := range inline {
		body = cat(body, ids[i], be32(len(c)), c)
	}
	for _, r := range recs {
		body = cat(body, r.encode())
	}
	return cat(head, v.seal(vaultKey, salt, labelLog, body, cat([]byte(adSegment), sum(head))))
}

// TestDecoderRefusesFailedChecks builds five small vaults from the
// specification's layouts, each with one fault that only a check of the
// decoder can see, since every seal in them is right: a keycheck block whose
// plaintext is the key id and the vault id in the wrong order (F-073); a
// keycheck block sealed under another key (F-072, F-073); an inline chunk
// whose id in the segment's table is not the chunk's (F-111); a cutoff run
// whose device tag is all zero (F-068); and a pack whose footer and frame
// name a chunk by an id that is not the chunk's (F-095). readVault must
// refuse each and name the rule. The golden vaults are valid, so they
// cannot show that these checks exist.
// Rules: F-068, F-072, F-073, F-095, F-111.
// Break it by: in authenticate, drop the comparison of the keycheck
// plaintext with the header's vault id and key id.
func TestDecoderRefusesFailedChecks(t *testing.T) {
	now := be64(1_700_000_000_000_000_000)
	cases := []struct {
		name, want string
		build      func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte)
	}{
		{"keycheck plaintext of the key id and the vault id", "F-073", func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte) {
			kf := v.keyFile(vaultID, keyID, vaultKey, recoveryKey, 0, 0, nil, nil)
			v.put("keys", v.keycheck(kf, vaultKey, cat(keyID, vaultID)), 0)
		}},
		{"keycheck sealed under another key", "keycheck block", func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte) {
			kf := v.keyFile(vaultID, keyID, vaultKey, recoveryKey, 0, 0, nil, nil)
			v.put("keys", v.keycheck(kf, v.random(32), cat(vaultID, keyID)), 0)
		}},
		{"inline chunk under another id", "F-111", func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte) {
			v.put("keys", v.keyFile(vaultID, keyID, vaultKey, recoveryKey, 0, 0, nil, nil), 0)
			chunk, id := []byte("an inline chunk"), v.random(32)
			put := rec{0x01, []fld{{0x01, v.random(16)}, {0x02, make([]byte, 16)}, {0x03, []byte("a")}, {0x04, []byte{1}},
				{0x05, uvarint(len(chunk))}, {0x06, now}, {0x07, []byte{0}}, {0x08, cat([]byte{2}, id, uvarint(len(chunk)))}, {0x0a, now}}}
			v.put("log", v.segmentWithIDs(keyID, vaultKey, v.random(16), 1, make([]byte, 32), nil, [][]byte{chunk}, [][]byte{id}, []rec{put}), 0)
		}},
		{"cutoff run of the all-zero device tag", "F-068", func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte) {
			oldID, oldKey := v.random(16), v.random(32)
			v.put("keys", v.keyFile(vaultID, oldID, oldKey, v.random(32), 0, 1, nil, nil), 0)
			retire := v.cutoff(vaultID, keyID, vaultKey, oldID, cat(make([]byte, 16), be32(1), be64(1), v.random(32)))
			v.put("keys", v.keyFile(vaultID, keyID, vaultKey, recoveryKey, 1, 2, cat(oldID, be32(1), oldKey), nil, retire), 1)
		}},
		{"pack frame under another id", "F-095", func(v *vaultBuilder, vaultID, keyID, vaultKey, recoveryKey []byte) {
			v.put("keys", v.keyFile(vaultID, keyID, vaultKey, recoveryKey, 0, 0, nil, nil), 0)
			v.put("packs", v.packWithIDs(keyID, vaultKey, [][]byte{[]byte("a chunk in a pack")}, [][]byte{v.random(32)}), 0)
		}},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			v := &vaultBuilder{t: t, dir: t.TempDir()}
			vaultID, keyID, vaultKey, recoveryKey := v.random(16), v.random(16), v.random(32), v.random(32)
			c.build(v, vaultID, keyID, vaultKey, recoveryKey)
			if _, err := readVault(v.dir, [][]byte{recoveryKey}); err == nil || !strings.Contains(err.Error(), c.want) {
				t.Errorf("readVault: %v, want an error that names %q", err, c.want)
			}
		})
	}
}

// keycheck returns a copy of the key file kf, which ends in its keycheck
// block, with that block sealed afresh over plain under vaultKey, with the
// right label, salt and associated data (F-048, F-072).
func (v *vaultBuilder) keycheck(kf, vaultKey, plain []byte) []byte {
	at := len(kf) - (1 + 4 + 32 + overhead)
	if kf[at] != 0x05 {
		v.t.Fatalf("the key file does not end in a keycheck block of 32 bytes")
	}
	sealed := v.seal(vaultKey, kf[28:44], labelKeycheck, plain, cat([]byte(adKeycheck), sum(kf[:at])))
	return cat(kf[:at], []byte{0x05}, be32(len(sealed)), sealed)
}
