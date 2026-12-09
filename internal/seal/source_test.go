// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package seal

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"go/ast"
	"go/parser"
	"go/token"
	"os"
	"strings"
	"testing"
)

// refStream returns the first n bytes of the F-151 stream for vector name v,
// written here from the rule's text, apart from the code under test.
func refStream(v string, n int) []byte {
	seed := sha256.Sum256([]byte("cc0/test-vectors/" + v))
	var out []byte
	for i := uint64(0); len(out) < n; i++ {
		block := sha256.Sum256(binary.BigEndian.AppendUint64(seed[:], i))
		out = append(out, block[:]...)
	}
	return out[:n]
}

// TestTestOnlySourceKnownAnswer pins the start of the stream for the vector
// name "hkdf" to bytes computed outside Go, with shasum and xxd: the seed is
// SHA-256("cc0/test-vectors/hkdf") and block i is SHA-256(seed || i) with i a
// big-endian u64. It also checks the reference stream above against them.
// Rules: F-151, F-001.
// Break it by: in vectorStream.read, write the counter with binary.LittleEndian.
func TestTestOnlySourceKnownAnswer(t *testing.T) {
	want := mustHex(t,
		"c65f90dfcd8a98a5002af47458a6dd51785152f7031756b0fe7b7dc4b4e59b1f",
		"8633f81176bd78b3228235d1091fb859febad142859de930cc5e7679a009b57e")
	if ref := refStream("hkdf", len(want)); !bytes.Equal(ref, want) {
		t.Fatalf("reference stream\n got %x\nwant %x", ref, want)
	}
	src := TestOnlySource("hkdf")
	k0, err := src.Key()
	if err != nil {
		t.Fatal(err)
	}
	k1, err := src.Key()
	if err != nil {
		t.Fatal(err)
	}
	if got := append(k0[:], k1[:]...); !bytes.Equal(got, want) {
		t.Fatalf("TestOnlySource(\"hkdf\")\n got %x\nwant %x", got, want)
	}
}

// TestTestOnlySourceDrawsInOrder checks that every draw takes the next bytes
// of the stream, in the order drawn and across block boundaries: a salt, a
// key, an id and a Seal's nonce, then the same draws from a second source of
// the same name give the same bytes, and a source of another name gives
// others.
// Rules: F-151, F-046.
// Break it by: in vectorStream.read, start each draw at a fresh block instead of where the last draw stopped.
func TestTestOnlySourceDrawsInOrder(t *testing.T) {
	draw := func(name string) []byte {
		t.Helper()
		src := TestOnlySource(name)
		salt, err := src.Salt()
		if err != nil {
			t.Fatal(err)
		}
		key, err := src.Key()
		if err != nil {
			t.Fatal(err)
		}
		id, err := src.ID()
		if err != nil {
			t.Fatal(err)
		}
		sealed, err := Seal(src, testKey(1), []byte("x"), nil)
		if err != nil {
			t.Fatal(err)
		}
		return bytes.Join([][]byte{salt[:], key[:], id[:], sealed[:NonceSize]}, nil)
	}
	got := draw("order")
	if want := refStream("order", SaltSize+KeySize+IDSize+NonceSize); !bytes.Equal(got, want) {
		t.Fatalf("draws\n got %x\nwant %x", got, want)
	}
	if again := draw("order"); !bytes.Equal(again, got) {
		t.Fatal("two sources of the same name gave different bytes")
	}
	if other := draw("other"); bytes.Equal(other, got) {
		t.Fatal("sources of two names gave the same bytes")
	}
}

// TestSealDrawsNonceFromSource checks that Seal takes its nonce from the
// source it is given and from nowhere else: under a deterministic source the
// whole sealed value is fixed and equals sealWithNonce with the stream's
// first 24 bytes, and it opens.
// Rules: F-046, F-151.
// Break it by: in Seal, draw the nonce with crypto/rand.Read instead of from src.
func TestSealDrawsNonceFromSource(t *testing.T) {
	key, pt, ad := testKey(1), []byte("plain"), []byte("ad")
	got, err := Seal(TestOnlySource("nonce"), key, pt, ad)
	if err != nil {
		t.Fatal(err)
	}
	want, err := sealWithNonce(key, refStream("nonce", NonceSize), pt, ad)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("Seal under TestOnlySource\n got %x\nwant %x", got, want)
	}
	if opened, err := Open(key, got, ad); err != nil || !bytes.Equal(opened, pt) {
		t.Fatalf("Open: (%q, %v)", opened, err)
	}
}

// TestSystemSourceDraws checks that the operating system's source, from
// SystemSource or the zero Source, fills every draw with fresh bytes: no two
// of 64 keys, salts or ids are equal, and no id is all zero.
// Rules: F-039, F-053, F-102, F-125.
// Break it by: make Source.read return without filling p when the source has no stream.
func TestSystemSourceDraws(t *testing.T) {
	for _, src := range []*Source{SystemSource(), new(Source)} {
		seen := map[string]bool{}
		fresh := func(kind string, b []byte, err error) {
			t.Helper()
			if err != nil {
				t.Fatalf("%s: %v", kind, err)
			}
			if seen[string(b)] {
				t.Fatalf("%s %x drawn twice", kind, b)
			}
			seen[string(b)] = true
		}
		for range 64 {
			k, err := src.Key()
			fresh("key", k[:], err)
			s, err := src.Salt()
			fresh("salt", s[:], err)
			id, err := src.ID()
			fresh("id", id[:], err)
			if id == ([IDSize]byte{}) {
				t.Fatal("an all-zero id")
			}
		}
	}
}

// TestDrawIDSkipsZero checks that an id draw that gives 16 zero bytes is
// discarded and the next 16 bytes are used, since vault ids, key ids, device
// tags and node ids are never all zero, and that a source that gives zero
// twice running is refused as broken rather than looped on.
// Rules: F-039, F-053, F-102, F-125.
// Break it by: in drawID, return the first draw without comparing it with zero.
func TestDrawIDSkipsZero(t *testing.T) {
	feed := func(blocks ...[]byte) func([]byte) error {
		return func(p []byte) error {
			copy(p, blocks[0])
			blocks = blocks[1:]
			return nil
		}
	}
	zero, one := make([]byte, IDSize), bytes.Repeat([]byte{1}, IDSize)
	id, err := drawID(feed(zero, one))
	if err != nil || !bytes.Equal(id[:], one) {
		t.Fatalf("zero then ones: got (%x, %v), want (%x, nil)", id, err, one)
	}
	id, err = drawID(feed(zero, zero, one))
	if err == nil || id != ([IDSize]byte{}) {
		t.Fatalf("zero twice: got (%x, %v), want an error", id, err)
	}
	broken := errors.New("broken")
	if _, err := drawID(func([]byte) error { return broken }); !errors.Is(err, broken) {
		t.Fatalf("read error: got %v, want it wrapped", err)
	}
}

// TestNilSourceRefused checks that a nil source is an error, not a panic,
// for every draw and for Seal.
// Rules: F-194.
// Break it by: remove the nil check from Source.read.
func TestNilSourceRefused(t *testing.T) {
	var src *Source
	if _, err := src.Key(); !errors.Is(err, ErrNilSource) {
		t.Errorf("Key: got %v, want ErrNilSource", err)
	}
	if _, err := src.Salt(); !errors.Is(err, ErrNilSource) {
		t.Errorf("Salt: got %v, want ErrNilSource", err)
	}
	if _, err := src.ID(); !errors.Is(err, ErrNilSource) {
		t.Errorf("ID: got %v, want ErrNilSource", err)
	}
	if got, err := Seal(nil, testKey(1), []byte("x"), nil); !errors.Is(err, ErrNilSource) || got != nil {
		t.Errorf("Seal: got (%x, %v), want (nil, ErrNilSource)", got, err)
	}
}

// TestDeterministicStreamOnlyFromTestOnlySource checks, in this package's
// non-test files, that the deterministic stream type is named only in its
// own declaration and methods, in the field of Source that holds it, and in
// TestOnlySource. With internal/archtest's rule that no non-test file uses a
// TestOnly name, this leaves production code only the operating system's
// source.
// Rules: F-152.
// Break it by: make SystemSource return &Source{stream: &vectorStream{used: sha256.Size}}.
func TestDeterministicStreamOnlyFromTestOnlySource(t *testing.T) {
	const stream = "vectorStream"
	entries, err := os.ReadDir(".")
	if err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	found := false
	for _, e := range entries {
		name := e.Name()
		if !strings.HasSuffix(name, ".go") || strings.HasSuffix(name, "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, name, nil, 0)
		if err != nil {
			t.Fatal(err)
		}
		for _, d := range f.Decls {
			if streamDeclAllowed(d, stream) {
				found = true
				continue
			}
			ast.Inspect(d, func(n ast.Node) bool {
				if id, ok := n.(*ast.Ident); ok && id.Name == stream {
					t.Errorf("%s names %s outside TestOnlySource", fset.Position(id.Pos()), stream)
				}
				return true
			})
		}
	}
	if !found {
		t.Fatalf("no declaration of %s found; this test checks nothing", stream)
	}
}

// streamDeclAllowed reports whether d may name the stream type: its own type
// declaration, a method on it, the Source type, or TestOnlySource.
func streamDeclAllowed(d ast.Decl, stream string) bool {
	switch d := d.(type) {
	case *ast.FuncDecl:
		if d.Recv == nil {
			return d.Name.Name == "TestOnlySource"
		}
		recv := d.Recv.List[0].Type
		if star, ok := recv.(*ast.StarExpr); ok {
			recv = star.X
		}
		id, ok := recv.(*ast.Ident)
		return ok && id.Name == stream
	case *ast.GenDecl:
		if d.Tok != token.TYPE || len(d.Specs) != 1 {
			return false
		}
		name := d.Specs[0].(*ast.TypeSpec).Name.Name
		return name == stream || name == "Source"
	}
	return false
}
