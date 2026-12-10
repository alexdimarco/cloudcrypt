// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package store

import (
	"errors"
	"fmt"
	"io"
	"io/fs"
	"strconv"
	"strings"
	"unicode/utf8"

	"github.com/alexdimarco/cloudcrypt/internal/names"
	"github.com/alexdimarco/cloudcrypt/internal/seal"
	"github.com/alexdimarco/cloudcrypt/internal/wire"
)

// Outcome is what an inspection concludes about a vault folder.
// cloudcrypt doctor turns it into its exit code (design 5.1).
type Outcome uint8

// The outcomes, from best to worst.
const (
	// OutcomeHealthy means that nothing needs attention. Notes may still be
	// listed: temporary and hidden files, and files that macOS or Windows
	// writes into folders (F-236), all of which readers skip, and key files
	// whose password slot is refused or that a password attempt would not
	// try.
	OutcomeHealthy Outcome = iota + 1
	// OutcomeAttention means that something needs attention: a file
	// misnamed, not delivered yet, malformed, too large or of another build,
	// something that is not a regular file or not part of the layout, or no
	// key file at all.
	OutcomeAttention
	// OutcomeTooOld means that this build refuses the vault: every key file
	// is of another format minor (F-164).
	OutcomeTooOld
	// OutcomeIncomplete means that something could not be read, so the
	// inspection did not see everything.
	OutcomeIncomplete
)

// Report is what Inspect found in a vault folder: one item per thing it
// lists, in ascending byte order of path, and the counts its summary gives.
type Report struct {
	items                     []item
	keyFiles, packs, segments int
	refused                   bool // by F-164
}

// item is one line of a report.
type item struct {
	path    string // relative to the vault folder, "/" separators; a folder's ends in "/"
	verdict verdict
	text    string // what was found, after the verdict
}

// verdict is what an item is found to be. The order is the summary's.
type verdict uint8

// The verdicts: ok, then those that need attention, then the one for what
// could not be read, then the notes.
const (
	vOK verdict = iota
	vMisnamed
	vNotDelivered
	vMalformed
	vTooLarge
	vUnsupported
	vNotRegular
	vNotFolder
	vStray
	vNoKeyFile
	vUnreadable
	vPasswordRefused
	vNotTried
	vTemporary
	vHidden
	vSystem // a file that macOS or Windows writes into folders (F-236)
	verdictCount
)

// verdictNames are the verdicts as a report line writes them.
var verdictNames = [verdictCount]string{
	vOK:              "ok",
	vMisnamed:        "misnamed",
	vNotDelivered:    "not delivered yet",
	vMalformed:       "malformed",
	vTooLarge:        "too large",
	vUnsupported:     "unsupported",
	vNotRegular:      "not a regular file",
	vNotFolder:       "not a folder",
	vStray:           "not part of the layout",
	vNoKeyFile:       "no key file",
	vUnreadable:      "could not be read",
	vPasswordRefused: "password slot refused",
	vNotTried:        "not tried",
	vTemporary:       "temporary",
	vHidden:          "hidden",
	vSystem:          "system",
}

// String returns the verdict as a report line writes it.
func (v verdict) String() string {
	if v < verdictCount {
		return verdictNames[v]
	}
	return "verdict(" + strconv.Itoa(int(v)) + ")"
}

// attention reports whether an item of this verdict needs attention.
func (v verdict) attention() bool { return v >= vMisnamed && v <= vNoKeyFile }

// Outcome returns what the report concludes: incomplete if anything could
// not be read, too old if this build refuses the vault (F-164), needs
// attention if any item does, and otherwise healthy.
func (r *Report) Outcome() Outcome {
	attention := false
	for _, it := range r.items {
		if it.verdict == vUnreadable {
			return OutcomeIncomplete
		}
		attention = attention || it.verdict.attention()
	}
	switch {
	case r.refused:
		return OutcomeTooOld
	case attention:
		return OutcomeAttention
	}
	return OutcomeHealthy
}

// WriteTo writes the report as cloudcrypt doctor prints it: one line per
// item, "<path> <verdict>: <what was found>", in ascending byte order of
// path, then a summary line. Each line ends with a line feed. The path is
// printed as quotePath gives it and every other text as escapeText gives
// it, so nothing from the vault folder can put a control character on the
// terminal.
func (r *Report) WriteTo(w io.Writer) (int64, error) {
	var b strings.Builder
	for _, it := range r.items {
		b.WriteString(it.line())
		b.WriteByte('\n')
	}
	b.WriteString(escapeText(r.summary()))
	b.WriteByte('\n')
	n, err := io.WriteString(w, b.String())
	return int64(n), err
}

// line returns the item as a report line, without its line feed.
func (it item) line() string {
	l := quotePath(it.path) + " " + it.verdict.String()
	if it.text != "" {
		l += ": " + escapeText(it.text)
	}
	return l
}

// summary returns the report's last line: the key files, packs and
// segments considered, how many items have each verdict, and the
// conclusion.
func (r *Report) summary() string {
	var n [verdictCount]int
	for _, it := range r.items {
		if it.verdict < verdictCount {
			n[it.verdict]++
		}
	}
	var b strings.Builder
	b.WriteString("summary: " + count(r.keyFiles, "key file", "key files") + ", " +
		count(r.packs, "pack", "packs") + ", " + count(r.segments, "segment", "segments"))
	sep := "; "
	for v, k := range n {
		if k > 0 {
			fmt.Fprintf(&b, "%s%d %s", sep, k, verdict(v))
			sep = ", "
		}
	}
	b.WriteString("; ")
	switch r.Outcome() {
	case OutcomeHealthy:
		b.WriteString("nothing needs attention")
	case OutcomeAttention:
		b.WriteString("needs attention")
	case OutcomeTooOld:
		b.WriteString("This vault was made by a different CloudCrypt build. Update CloudCrypt or make a new vault.")
	default:
		b.WriteString("doctor could not read everything")
	}
	return b.String()
}

// item returns the report line of a file of a type's folder. The verdict
// comes from the first of these that applies: refused, misnamed (F-019,
// F-021), password slot refused (F-076), not tried (F-077), ok; then what
// the file's header says, unverified.
func (f *vaultFile) item() item {
	if f.err != nil {
		return f.refusal()
	}
	var d detail
	switch {
	case f.copyOf != nil:
		d.add(vMisnamed, "an extra copy of "+quotePath(f.copyOf.path))
	case f.path != f.canon:
		d.add(vMisnamed, "its content names it "+quotePath(f.canon))
	}
	if f.kind == KindKey && f.copyOf == nil {
		if err := f.kf.PasswordRefused(); err != nil {
			d.add(vPasswordRefused, passwordReason(err)+"; the password is not tried on it")
		} else if f.notTried != "" {
			d.add(vNotTried, f.notTried)
		}
	}
	d.text = append(d.text, f.facts())
	if f.kind == KindKey && f.kf.Unverified.NamesProfile != names.ProfileID {
		d.text = append(d.text, fmt.Sprintf("names profile %d, not this build's %d: names can render differently on this device; data is not affected", f.kf.Unverified.NamesProfile, names.ProfileID))
	}
	return item{path: f.path, verdict: d.v, text: strings.Join(d.text, "; ")}
}

// detail builds an item's verdict and text: the first verdict added is the
// item's and its text comes first; a later one is written "verdict: text".
// With no verdict added, the item is ok.
type detail struct {
	v    verdict
	text []string
}

// add adds a finding.
func (d *detail) add(v verdict, text string) {
	if len(d.text) == 0 {
		d.v = v
		d.text = append(d.text, text)
		return
	}
	d.text = append(d.text, v.String()+": "+text)
}

// refusal returns the report line of a file that a reader refuses, by the
// class of F-008 its refusal has.
func (f *vaultFile) refusal() item {
	var v verdict
	switch wire.ClassOf(f.err) {
	case wire.NotDelivered:
		v = vNotDelivered
	case wire.TooLarge:
		v = vTooLarge
	case wire.Unsupported:
		v = vUnsupported
	default:
		v = vMalformed
	}
	var text []string
	if !f.fits && v != vTooLarge {
		text = append(text, "misnamed")
	}
	switch {
	case v == vNotDelivered && f.size == 0:
		text = append(text, "empty")
	case v == vNotDelivered:
		text = append(text, "its bytes do not hash to its name")
	case v == vTooLarge:
		text = append(text, fmt.Sprintf("more than the %d bytes a %s may hold", capOf(f.kind), nounOf(f.kind)))
	default:
		text = append(text, refusalText(f.err))
	}
	return item{path: f.path, verdict: v, text: strings.Join(text, "; ")}
}

// facts describes a file that passed every check that needs no key, from
// its header as read: nothing in it is authenticated.
func (f *vaultFile) facts() string {
	switch f.kind {
	case KindKey:
		h := f.kf.Unverified
		return fmt.Sprintf("key file of vault %x, file generation %d, key id %x, key generation %d, password hashing %d KiB, %s, %s",
			h.VaultID, h.FileGen, h.KeyID, h.KeyGen, h.Argon.MemoryKiB,
			count(h.Argon.Passes, "pass", "passes"), count(h.Argon.Lanes, "lane", "lanes"))
	case KindSegment:
		return fmt.Sprintf("segment under key id %x", f.keyID)
	}
	return fmt.Sprintf("pack under key id %x", f.keyID)
}

// nounOf names a kind's files.
func nounOf(kind Kind) string {
	switch kind {
	case KindKey:
		return "key file"
	case KindSegment:
		return "segment"
	}
	return "pack"
}

// passwordReason returns F-076's reason for a refused password slot.
func passwordReason(err error) string {
	if errors.Is(err, seal.ErrParamsOutOfRange) {
		return "password-hashing numbers out of range"
	}
	return "below this version's minimum password-hashing cost"
}

// refusalText returns where and why a decoder refused a file, without the
// class, which the line's verdict gives.
func refusalText(err error) string {
	var we *wire.Error
	switch {
	case !errors.As(err, &we) || we.Err == nil:
		return err.Error()
	case we.Offset < 0:
		return we.Err.Error()
	}
	return fmt.Sprintf("at byte %d: %v", we.Offset, we.Err)
}

// kindPhrase names what fi is, as a report line says it.
func kindPhrase(fi fs.FileInfo) string {
	switch t := fi.Mode().Type(); {
	case t == 0:
		return "a file"
	case t == fs.ModeDir:
		return "a folder"
	case t&fs.ModeSymlink != 0:
		return "a symbolic link"
	case t&fs.ModeNamedPipe != 0:
		return "a named pipe"
	case t&fs.ModeSocket != 0:
		return "a socket"
	case t&fs.ModeDevice != 0:
		return "a device"
	case t&fs.ModeDir != 0:
		return "a folder that is also a reparse point"
	}
	return "an irregular file, such as a reparse point"
}

// count returns n and a noun, singular for one.
func count[N ~int | ~uint8 | ~uint32](n N, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

// quotePath returns a path from the vault folder as a report prints it:
// unchanged when it holds only ASCII letters, digits, ".", "_", "-" and
// "/", as every vault file's name does; otherwise in double quotes, with
// Go's escapes (strconv.Quote) for every quote and backslash, every control
// character, every character that is not printable, such as a
// bidirectional override or a zero-width space, and every byte that is not
// UTF-8. So a hostile name can neither drive the terminal nor pass for
// another name, and a quoted path ends at its closing quote.
func quotePath(p string) string {
	if p == "" {
		return `""`
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		if !('a' <= c && c <= 'z' || 'A' <= c && c <= 'Z' || '0' <= c && c <= '9' || strings.IndexByte("._-/", c) >= 0) {
			return strconv.Quote(p)
		}
	}
	return p
}

// escapeText returns s with every character that is not printable, and
// every byte that is not UTF-8, written as a Go escape, as quotePath does,
// but without quotes: for the text of a line, which holds no name from the
// vault folder unquoted.
func escapeText(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && size <= 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case !strconv.IsPrint(r):
			q := strconv.QuoteRune(r)
			b.WriteString(q[1 : len(q)-1])
		default:
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
