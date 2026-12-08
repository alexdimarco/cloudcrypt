// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package plainout

import (
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
)

// srSupportedSystems is the specification the table is checked against: the
// sync clients the design names (J2 step 2) and, for each, the operating
// systems its vendor makes a desktop client for. OneDrive, iCloud Drive and
// Google Drive have no vendor client for Linux.
func srSupportedSystems() map[string][]string {
	return map[string][]string{
		"Nextcloud":    {"linux", "darwin", "windows"},
		"Dropbox":      {"linux", "darwin", "windows"},
		"OneDrive":     {"darwin", "windows"},
		"iCloud Drive": {"darwin", "windows"},
		"Google Drive": {"darwin", "windows"},
		"Syncthing":    {"linux", "darwin", "windows"},
	}
}

// srPlaceholders is the placeholder set that the SyncRootEntry
// documentation and docs/sync-root-markers.md describe, by operating
// system. Absolute paths, drive letters and registry hives are checked
// separately in srCheckPath.
func srPlaceholders() map[string][]string {
	return map[string][]string{
		"linux":   {"~", "$XDG_CONFIG_HOME", "$XDG_STATE_HOME"},
		"darwin":  {"~"},
		"windows": {"%USERPROFILE%", "%APPDATA%", "%LOCALAPPDATA%", "%OneDrive%", "%OneDriveConsumer%", "%OneDriveCommercial%"},
	}
}

// srOSHeadings maps the operating-system headings of docs/sync-root-markers.md
// to the GOOS values of the table.
func srOSHeadings() map[string]string {
	return map[string]string{"Linux": "linux", "macOS": "darwin", "Windows": "windows"}
}

// TestSyncRootTableCoversEverySupportedClientAndSystem checks that the table
// has an entry for each sync client the design names on each operating
// system that client runs on, that each entry offers at least one way to
// find a root (a location, a configuration or a marker), and that the table
// holds nothing else. The refusal of plaintext in a detected root is M3's
// placement check; this test pins the data that check will read.
//
// Scenario: SC-34 (partial).
// Break it by: deleting the Windows entry from oneDriveEntries in syncroots.go, or emptying its Locations, Configs and Markers.
func TestSyncRootTableCoversEverySupportedClientAndSystem(t *testing.T) {
	want := srSupportedSystems()
	seen := make(map[string]bool)
	for _, e := range SyncRootTable() {
		systems, ok := want[e.Client]
		if !ok {
			t.Errorf("entry for %q, which is not a supported client", e.Client)
			continue
		}
		if !slices.Contains(systems, e.GOOS) {
			t.Errorf("%s: entry for %q, which is not a system it supports", e.Client, e.GOOS)
		}
		if len(e.Locations)+len(e.Configs)+len(e.Markers) == 0 {
			t.Errorf("%s on %s: no location, configuration or marker to find a root by", e.Client, e.GOOS)
		}
		seen[e.Client+" on "+e.GOOS] = true
	}
	for _, client := range slices.Sorted(maps.Keys(want)) {
		for _, goos := range want[client] {
			if !seen[client+" on "+goos] {
				t.Errorf("%s on %s: no entry", client, goos)
			}
		}
	}
}

// srSourced is one provenance string of an entry, labelled with its fact.
type srSourced struct {
	label  string
	source string
}

// srSourcedFacts lists every provenance string in e, a configuration giving
// two: one for its file and one for its field.
func srSourcedFacts(e SyncRootEntry) []srSourced {
	var out []srSourced
	for _, l := range e.Locations {
		out = append(out, srSourced{"location " + l.Path, l.Source})
	}
	for _, c := range e.Configs {
		out = append(out,
			srSourced{"config " + c.Path, c.Source},
			srSourced{"field " + c.Field + " of " + c.Path, c.FieldSource})
	}
	for _, m := range e.Markers {
		out = append(out, srSourced{"marker " + m.Name, m.Source})
	}
	for _, tr := range e.Traps {
		out = append(out, srSourced{"trap " + tr.Text, tr.Source})
	}
	return out
}

// srValidSource reports whether s is "[recall]" or "[docs: https://...]"
// with a URL that has no spaces or brackets.
func srValidSource(s string) bool {
	if s == "[recall]" {
		return true
	}
	url, ok := strings.CutPrefix(s, "[docs: https://")
	if !ok {
		return false
	}
	url, ok = strings.CutSuffix(url, "]")
	return ok && url != "" && !strings.ContainsAny(url, " \t\r\n[]")
}

// TestSyncRootSourcesAreRecallOrDocs checks that every fact in the table,
// and a configuration's field separately from its file, carries its
// provenance: "[docs: <https URL>]" when it was confirmed in the vendor's
// public documentation, or "[recall]" when it is unverified.
//
// Break it by: changing any Source or FieldSource in syncroots.go to "", "docs" or "[docs: http://example.com]".
func TestSyncRootSourcesAreRecallOrDocs(t *testing.T) {
	for _, e := range SyncRootTable() {
		for _, f := range srSourcedFacts(e) {
			if !srValidSource(f.source) {
				t.Errorf("%s on %s: %s: source %q is neither [recall] nor [docs: https://...]", e.Client, e.GOOS, f.label, f.source)
			}
		}
	}
}

// srCheckPath reports whether p follows the documented path syntax on goos:
// "/" between elements; a first element that is a documented placeholder,
// an empty element (an absolute path, Linux and macOS only), a drive
// letter (Windows only) or, for a registry key, HKCU or HKLM (Windows
// only); and plain names after it.
func srCheckPath(goos string, registry bool, p string) error {
	if p == "" {
		return errors.New("empty path")
	}
	if strings.Contains(p, `\`) {
		return errors.New(`contains \; paths use / on every system`)
	}
	elems := strings.Split(p, "/")
	first, rest := elems[0], elems[1:]
	switch {
	case registry:
		if goos != "windows" || (first != "HKCU" && first != "HKLM") {
			return fmt.Errorf("a registry key starts with HKCU or HKLM and exists only on windows, not %q on %s", first, goos)
		}
	case first == "":
		if goos == "windows" || len(rest) == 0 {
			return errors.New("an absolute path is allowed only on linux and darwin, and never / alone")
		}
	case srIsDriveLetter(first):
		if goos != "windows" {
			return fmt.Errorf("drive %q on %s", first, goos)
		}
	case !slices.Contains(srPlaceholders()[goos], first):
		return fmt.Errorf("first element %q is not a documented placeholder on %s", first, goos)
	}
	for _, el := range rest {
		if err := srCheckName(el); err != nil {
			return fmt.Errorf("element %q: %w", el, err)
		}
	}
	return nil
}

// srCheckName reports whether name is one plain file or folder name: not
// empty, not "." or "..", not the "~" placeholder, and free of separators
// and of the placeholder and pattern characters other than "*".
func srCheckName(name string) error {
	switch {
	case name == "" || name == "." || name == "..":
		return errors.New("not a name")
	case name == "~":
		return errors.New("~ is a placeholder, allowed only as a path's first element")
	case strings.ContainsAny(name, `/\:%$?[]`):
		return errors.New(`contains one of / \ : % $ ? [ ]`)
	}
	return nil
}

// srIsDriveLetter reports whether s is a Windows drive such as "G:".
func srIsDriveLetter(s string) bool {
	return len(s) == 2 && s[1] == ':' && 'A' <= s[0] && s[0] <= 'Z'
}

// TestSyncRootPathsFollowThePlaceholderSyntax checks that every location
// and configuration path is written in the one documented syntax, with
// placeholders from the documented set for its operating system only, and
// that every configuration names a known format and a field.
//
// Break it by: writing a location in syncroots.go as "%PROGRAMDATA%/Dropbox", "$HOME/Dropbox" or "C:\Users\x\Dropbox", or giving a darwin entry a "%APPDATA%" path.
func TestSyncRootPathsFollowThePlaceholderSyntax(t *testing.T) {
	formats := []ConfigFormat{FormatINI, FormatJSON, FormatXML, FormatRegistry}
	for _, e := range SyncRootTable() {
		for _, l := range e.Locations {
			if err := srCheckPath(e.GOOS, false, l.Path); err != nil {
				t.Errorf("%s on %s: location %q: %v", e.Client, e.GOOS, l.Path, err)
			}
		}
		for _, c := range e.Configs {
			if !slices.Contains(formats, c.Format) {
				t.Errorf("%s on %s: config %q: format %q is not one of %v", e.Client, e.GOOS, c.Path, c.Format, formats)
			}
			if c.Field == "" {
				t.Errorf("%s on %s: config %q: no field", e.Client, e.GOOS, c.Path)
			}
			if err := srCheckPath(e.GOOS, c.Format == FormatRegistry, c.Path); err != nil {
				t.Errorf("%s on %s: config %q: %v", e.Client, e.GOOS, c.Path, err)
			}
		}
	}
}

// TestSyncRootMarkerNamesArePlainNames checks that every marker is one
// file or folder name, never a path: a detector compares it with the names
// inside a candidate folder.
//
// Break it by: renaming a marker in syncroots.go to ".dropbox/", "sub/.stfolder" or "%APPDATA%".
func TestSyncRootMarkerNamesArePlainNames(t *testing.T) {
	for _, e := range SyncRootTable() {
		for _, m := range e.Markers {
			if err := srCheckName(m.Name); err != nil {
				t.Errorf("%s on %s: marker %q: %v", e.Client, e.GOOS, m.Name, err)
			}
		}
	}
}

// TestSyncRootTableHasNoDuplicates checks that each client and system has
// one entry, and that no entry repeats a location, a configuration field,
// a marker or a trap.
//
// Break it by: listing the same marker twice in one entry in syncroots.go, or adding a second Syncthing entry for linux.
func TestSyncRootTableHasNoDuplicates(t *testing.T) {
	entries := make(map[string]bool)
	for _, e := range SyncRootTable() {
		key := e.Client + " on " + e.GOOS
		if entries[key] {
			t.Errorf("%s: more than one entry", key)
		}
		entries[key] = true

		var facts []string
		for _, l := range e.Locations {
			facts = append(facts, "location "+l.Path)
		}
		for _, c := range e.Configs {
			facts = append(facts, "config "+c.Path+" field "+c.Field)
		}
		for _, m := range e.Markers {
			facts = append(facts, "marker "+m.Name)
		}
		for _, tr := range e.Traps {
			facts = append(facts, "trap "+tr.Text)
		}
		seen := make(map[string]bool)
		for _, f := range facts {
			if seen[f] {
				t.Errorf("%s: %s is listed twice", key, f)
			}
			seen[f] = true
		}
	}
}

// TestSyncRootsForReturnsTheTableEntriesForEachSystem checks that the
// lookup returns exactly the table's entries for linux, darwin and windows,
// in table order, and nothing for any other GOOS value.
//
// Break it by: making SyncRootsFor return SyncRootTable() without filtering by goos, or return nil.
func TestSyncRootsForReturnsTheTableEntriesForEachSystem(t *testing.T) {
	table := SyncRootTable()
	for _, goos := range []string{"linux", "darwin", "windows"} {
		var want []SyncRootEntry
		for _, e := range table {
			if e.GOOS == goos {
				want = append(want, e)
			}
		}
		if len(want) == 0 {
			t.Errorf("%s: the table holds no entries", goos)
		}
		if got := SyncRootsFor(goos); !reflect.DeepEqual(got, want) {
			t.Errorf("SyncRootsFor(%q) returned %d entries that differ from the table's %d", goos, len(got), len(want))
		}
	}
	for _, goos := range []string{"", "freebsd", "plan9", "js", "android", "ios", "macos", "Linux", "WINDOWS"} {
		if got := SyncRootsFor(goos); len(got) != 0 {
			t.Errorf("SyncRootsFor(%q) returned %d entries, want none", goos, len(got))
		}
	}
}

// TestSyncRootTableIsBuiltAfreshOnEachCall checks that a caller who changes
// the table it received does not change what the next caller gets, so the
// table is not shared mutable state.
//
// Break it by: keeping the table in a package-level variable that SyncRootTable returns without building or copying it.
func TestSyncRootTableIsBuiltAfreshOnEachCall(t *testing.T) {
	first := SyncRootTable()
	if len(first) == 0 || len(first[0].Locations) == 0 {
		t.Fatal("the first entry has no location to change")
	}
	client, path := first[0].Client, first[0].Locations[0].Path
	first[0].Client = "changed by a caller"
	first[0].Locations[0].Path = "changed by a caller"

	second := SyncRootTable()
	if second[0].Client != client || second[0].Locations[0].Path != path {
		t.Errorf("a caller's change reached the next call: client %q, path %q", second[0].Client, second[0].Locations[0].Path)
	}
}

// TestSyncRootTrapsIncludeTheDesignsNamedTraps checks that every trap has
// a declared kind and a text, and that the traps the design names are
// recorded: OneDrive redirecting Desktop and Documents on Windows (J2 step
// 5, 8.6), online-only placeholders of OneDrive and iCloud Drive (section
// 2's table, 7.3), and Google Drive for desktop's virtual drive letter on
// Windows.
//
// Break it by: deleting the Known Folder Move trap from the Windows OneDrive entry in syncroots.go, or giving a trap the kind TrapKind("other").
func TestSyncRootTrapsIncludeTheDesignsNamedTraps(t *testing.T) {
	kinds := []TrapKind{TrapRedirectedFolders, TrapUnlistedRoot, TrapOnlineOnly, TrapVirtualDrive, TrapLinkedPath}
	recorded := make(map[string]bool)
	for _, e := range SyncRootTable() {
		for _, tr := range e.Traps {
			if !slices.Contains(kinds, tr.Kind) {
				t.Errorf("%s on %s: trap %q has kind %q, which is not declared", e.Client, e.GOOS, tr.Text, tr.Kind)
			}
			if tr.Text == "" {
				t.Errorf("%s on %s: a %q trap has no text", e.Client, e.GOOS, tr.Kind)
			}
			recorded[e.Client+" on "+e.GOOS+": "+string(tr.Kind)] = true
		}
	}
	for _, want := range []string{
		"OneDrive on windows: " + string(TrapRedirectedFolders),
		"OneDrive on windows: " + string(TrapOnlineOnly),
		"OneDrive on darwin: " + string(TrapOnlineOnly),
		"iCloud Drive on darwin: " + string(TrapOnlineOnly),
		"Google Drive on windows: " + string(TrapVirtualDrive),
	} {
		if !recorded[want] {
			t.Errorf("%s: no such trap recorded", want)
		}
	}
}

// srRenderFacts returns the document lines that state e's facts, in the
// order the table holds them. TestSyncRootMarkersDocMatchesTable compares
// them with docs/sync-root-markers.md.
func srRenderFacts(e SyncRootEntry) []string {
	var lines []string
	for _, l := range e.Locations {
		lines = append(lines, "- Location: `"+l.Path+"`"+srWithNote(l.Note)+". "+l.Source)
	}
	for _, c := range e.Configs {
		lines = append(lines, "- Config: `"+c.Path+"` ("+string(c.Format)+"), roots in `"+c.Field+"`"+srWithNote(c.Note)+
			". File "+c.Source+"; field "+c.FieldSource+".")
	}
	for _, m := range e.Markers {
		lines = append(lines, "- Marker: `"+m.Name+"`"+srWithNote(m.Note)+". "+m.Source)
	}
	for _, tr := range e.Traps {
		lines = append(lines, "- Trap, "+string(tr.Kind)+": "+tr.Text+" "+tr.Source)
	}
	return lines
}

// srWithNote returns note after a comma, or nothing when note is empty.
func srWithNote(note string) string {
	if note == "" {
		return ""
	}
	return ", " + note
}

// srDocFactLines returns the bullet lines of doc that sit under a "## <client>"
// heading and a "### Linux", "### macOS" or "### Windows" heading, keyed
// by client and GOOS. Bullets elsewhere are prose and are not returned.
func srDocFactLines(doc string) map[string][]string {
	out := make(map[string][]string)
	client, goos := "", ""
	for _, line := range strings.Split(doc, "\n") {
		line = strings.TrimRight(line, " \r")
		switch {
		case strings.HasPrefix(line, "## "):
			client, goos = strings.TrimPrefix(line, "## "), ""
		case strings.HasPrefix(line, "### "):
			goos = srOSHeadings()[strings.TrimPrefix(line, "### ")]
		case strings.HasPrefix(line, "- ") && client != "" && goos != "":
			out[client+" on "+goos] = append(out[client+" on "+goos], line)
		}
	}
	return out
}

// srFirstParagraph returns the first paragraph of doc that is not a heading.
func srFirstParagraph(doc string) string {
	var para []string
	for _, line := range strings.Split(doc, "\n") {
		line = strings.TrimSpace(line)
		switch {
		case line == "" && len(para) > 0:
			return strings.Join(para, " ")
		case line == "" || (len(para) == 0 && strings.HasPrefix(line, "#")):
			continue
		default:
			para = append(para, line)
		}
	}
	return strings.Join(para, " ")
}

// TestSyncRootMarkersDocMatchesTable checks that docs/sync-root-markers.md,
// the copy of the table the repository owner checks, states exactly the
// facts SyncRootTable holds, each with the same provenance, under the
// client's "##" heading and the system's "###" heading, and that it opens
// by saying [recall] facts are unverified and detection is best effort
// (C5). A correction made in one place must be made in the other.
//
// Break it by: changing one fact's Source in syncroots.go without changing docs/sync-root-markers.md, or deleting a fact line from the document.
func TestSyncRootMarkersDocMatchesTable(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("..", "..", "docs", "sync-root-markers.md"))
	if err != nil {
		t.Fatalf("read the owner's copy of the table: %v", err)
	}
	doc := string(raw)
	for _, phrase := range []string{"[recall]", "best effort", "C5"} {
		if !strings.Contains(srFirstParagraph(doc), phrase) {
			t.Errorf("the document's opening paragraph does not mention %q", phrase)
		}
	}

	got := srDocFactLines(doc)
	want := make(map[string][]string)
	for _, e := range SyncRootTable() {
		want[e.Client+" on "+e.GOOS] = srRenderFacts(e)
	}
	for _, key := range slices.Sorted(maps.Keys(want)) {
		if !slices.Equal(got[key], want[key]) {
			t.Errorf("%s: the document differs from the table, which renders as:\n%s", key, strings.Join(want[key], "\n"))
		}
	}
	for _, key := range slices.Sorted(maps.Keys(got)) {
		if _, ok := want[key]; !ok {
			t.Errorf("%s: the document has a section the table does not", key)
		}
	}
}
