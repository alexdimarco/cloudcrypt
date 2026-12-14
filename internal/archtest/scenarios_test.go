// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package archtest

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"unicode"
	"unicode/utf8"
)

// The scenario catalogue's path from the module root, the header of its one
// table, and the Break it by text a planned row keeps until its test exists.
const (
	scnCataloguePath = "docs/scenarios.md"
	scnHeader        = "ID | Situation | Expected result | Runs on | Break it by | Milestone | Status | Tests"
	scnPlaceholder   = "written with the test"
)

// The positions in a catalogue row of the cells the checks read, and the
// number of cells every row must have.
const (
	scnColID        = 0
	scnColBreakItBy = 4
	scnColMilestone = 5
	scnColStatus    = 6
	scnColTests     = 7
	scnColumns      = 8
)

// Where the catalogue parser stands relative to the table.
const (
	scnBeforeTable = iota
	scnAtDelimiter
	scnInTable
	scnAfterTable
)

// scnRow holds the checked cells of one catalogue row.
type scnRow struct {
	line      int // line number in the catalogue, counting from 1
	id        string
	breakItBy string
	milestone string
	status    string
	tests     string
}

// scnCitation is one scenario ID cited on a "Scenario:" comment line of a
// _test.go file.
type scnCitation struct {
	at  string // module-relative file and line, such as internal/seal/seal_test.go:12
	id  string
	dir string // module-relative package folder of the file
	fn  string // the top-level function whose doc comment holds the line, if any
}

// TestScenarioCatalogue checks docs/scenarios.md (design 11.3) both ways:
// each row is well formed and every test it names exists and cites it, and
// every scenario a test cites has a row. scnCheckAll lists the rules.
//
// Break it by: renaming a row in docs/scenarios.md from SC-01 to SC-1.
func TestScenarioCatalogue(t *testing.T) {
	for _, problem := range scnCheckAll(scnModuleRoot(t)) {
		t.Error(problem)
	}
}

// TestScnChecksCatchPlantedDefects plants one defect at a time in a small
// module in a temporary folder and requires scnCheckAll to report it, while
// the unplanted module must pass. A check that stopped working would leave
// TestScenarioCatalogue green; this test turns red instead.
//
// Break it by: making scnCheckRows, scnCheckTests or scnCheckCitations return nil.
func TestScnChecksCatchPlantedDefects(t *testing.T) {
	const catalogue, testFile = scnCataloguePath, "internal/demo/demo_test.go"
	cases := []struct {
		name, file, from, to, want string
	}{
		{"unplanted module passes", "", "", "", ""},
		{"ID with one digit", catalogue, "| SC-01 |", "| SC-1 |", "malformed ID"},
		{"ID with an upper-case letter", catalogue, "| SC-01a |", "| SC-01A |", "malformed ID"},
		{"repeated ID", catalogue, "| SC-01a |", "| SC-01 |", "duplicate ID"},
		{"row with a cell missing", catalogue, "| planned |  |", "| planned |", "row has 7 cells"},
		{"planned row with no milestone", catalogue, "| M2 | planned |", "|  | planned |", "names no milestone"},
		{"unknown status", catalogue, "| planned |", "| done |", "unknown status"},
		{"built row keeps the placeholder", catalogue, "| Delete the guard. |", "| " + scnPlaceholder + " |", "no Break it by note"},
		{"built row names no test", catalogue, "| internal/demo TestDemo |", "|  |", "names no test"},
		{"Tests entry with one field", catalogue, "internal/demo TestDemo", "internal/demo/TestDemo", "malformed Tests entry"},
		{"Tests entry outside the module", catalogue, "internal/demo TestDemo", "../demo TestDemo", "not relative to the module root"},
		{"Tests entry naming a helper", catalogue, "internal/demo TestDemo", "internal/demo demoHelper", "not a test function name"},
		{"named test missing", catalogue, "internal/demo TestDemo", "internal/demo TestGone", "no test function TestGone"},
		{"named test cites another row", testFile, "SC-02.", "SC-01.", "does not cite SC-02"},
		{"citation with no row", testFile, "SC-02.", "SC-02, SC-99.", "SC-99, which has no row"},
		{"malformed citation", testFile, "SC-02.", "SC-02, SC-4.", "SC-4, which has no row"},
		{"citation of a planned row", testFile, "SC-02.", "SC-02, SC-01.", "SC-01, whose row is planned"},
		{"citing test missing from the row", testFile, scnDemoFunc, scnDemoFunc + scnDemoOther, "row SC-02 does not name internal/demo TestOther"},
		{"header renamed", catalogue, "| Tests |", "| Test |", "no table with the header"},
		{"table line after the table", catalogue, scnDemoRows, scnDemoRows + "\n| SC-03 | stray |\n", "outside the catalogue table"},
		{"table with no rows", catalogue, scnDemoRows, "", "has no rows"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{catalogue: scnDemoCatalogue, testFile: scnDemoTest}
			if c.file != "" {
				if !strings.Contains(files[c.file], c.from) {
					t.Fatalf("%s has no %q to replace, so nothing would be planted", c.file, c.from)
				}
				files[c.file] = strings.Replace(files[c.file], c.from, c.to, 1)
			}
			root := t.TempDir()
			for name, body := range files {
				path := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			problems := scnCheckAll(root)
			if c.want == "" {
				for _, p := range problems {
					t.Errorf("unplanted module: %v", p)
				}
				return
			}
			for _, p := range problems {
				if strings.Contains(p.Error(), c.want) {
					return
				}
			}
			t.Errorf("planted %q in %s: want a problem containing %q, got %v", c.to, c.file, c.want, problems)
		})
	}
}

// scnDemoRows are the rows of scnDemoCatalogue: two planned rows, one of them
// a sub-case, and a built row whose test is TestDemo in scnDemoTest.
const scnDemoRows = "" +
	"| SC-01 | A situation. | A result. | unit | written with the test | M2 | planned |  |\n" +
	"| SC-01a | A sub-case. | A result. | simulator | written with the test | M2 | planned |  |\n" +
	"| SC-02 | A situation. | A result. | real files | Delete the guard. | M1 | built | internal/demo TestDemo |\n"

// scnDemoCatalogue is a small valid catalogue for
// TestScnChecksCatchPlantedDefects.
const scnDemoCatalogue = "# Scenarios\n\nIntroduction.\n\n| " + scnHeader + " |\n" +
	"|---|---|---|---|---|---|---|---|\n" + scnDemoRows + "\nNotes.\n"

// scnDemoTest is the test file that scnDemoCatalogue's built row names.
const scnDemoTest = `package demo

import "testing"

// TestDemo stands in for a scenario's test.
//
// Scenario: SC-02.
// Break it by: deleting it.
` + scnDemoFunc

// scnDemoFunc is the declaration of TestDemo in scnDemoTest.
const scnDemoFunc = "func TestDemo(t *testing.T) {}\n"

// scnDemoOther is a second test that cites SC-02 but is not in its row.
const scnDemoOther = `
// TestOther cites a row that does not name it.
//
// Scenario: SC-02.
// Break it by: deleting it.
func TestOther(t *testing.T) {}
`

// scnModuleRoot returns the nearest folder at or above the working directory
// that holds go.mod; under go test that is the module root.
func scnModuleRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatalf("finding the module root: %v", err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("finding the module root: no go.mod at or above the working directory")
		}
		dir = parent
	}
}

// scnCheckAll applies the catalogue's rules to the module rooted at root and
// returns one problem per breach, naming the file and line at fault:
//   - docs/scenarios.md holds one table, headed by scnHeader, and each of its
//     rows has scnColumns cells;
//   - each ID is SC-nn, or SC-nn and one lowercase letter for a sub-case,
//     and appears once;
//   - each status is planned, partial or built; a planned row names its
//     milestone; a partial or built row has a Break it by note and a test;
//   - each Tests entry, "<package folder> <TestName>" with entries separated
//     by semicolons, names a test function in that folder's _test.go files
//     whose doc comment cites the row's ID on a "Scenario:" line;
//   - every scenario cited on a "Scenario:" comment line in a _test.go file
//     of the repository has a row, and that row is not planned;
//   - a test function whose doc comment cites a row is named in that row's
//     Tests cell.
func scnCheckAll(root string) []error {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(scnCataloguePath)))
	if err != nil {
		return []error{fmt.Errorf("reading the scenario catalogue: %w", err)}
	}
	rows, problems := scnParseCatalogue(string(data))
	problems = append(problems, scnCheckRows(rows)...)
	problems = append(problems, scnCheckTests(root, rows)...)
	citations, walkProblems := scnFindCitations(root)
	problems = append(problems, walkProblems...)
	return append(problems, scnCheckCitations(citations, rows)...)
}

// scnParseCatalogue returns the rows of the catalogue's one table. A table
// line anywhere else, a header without its delimiter row, a row with the
// wrong number of cells, and a missing or empty table are problems.
func scnParseCatalogue(text string) ([]scnRow, []error) {
	var rows []scnRow
	var problems []error
	where := scnBeforeTable
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "|") {
			if where == scnInTable {
				where = scnAfterTable
			}
			continue
		}
		at := fmt.Sprintf("%s:%d", scnCataloguePath, i+1)
		cells := scnSplitCells(line)
		switch {
		case where == scnBeforeTable && strings.Join(cells, " | ") == scnHeader:
			where = scnAtDelimiter
		case where == scnAtDelimiter:
			if !scnIsDelimiterRow(cells) {
				problems = append(problems, fmt.Errorf("%s: want the delimiter row under the header", at))
			}
			where = scnInTable
		case where == scnInTable && len(cells) != scnColumns:
			problems = append(problems, fmt.Errorf("%s: row has %d cells, want %d", at, len(cells), scnColumns))
		case where == scnInTable:
			rows = append(rows, scnRow{
				line:      i + 1,
				id:        cells[scnColID],
				breakItBy: cells[scnColBreakItBy],
				milestone: cells[scnColMilestone],
				status:    cells[scnColStatus],
				tests:     cells[scnColTests],
			})
		default:
			problems = append(problems, fmt.Errorf("%s: table line outside the catalogue table", at))
		}
	}
	switch {
	case where == scnBeforeTable:
		problems = append(problems, fmt.Errorf("%s: no table with the header %q", scnCataloguePath, "| "+scnHeader+" |"))
	case len(rows) == 0:
		problems = append(problems, fmt.Errorf("%s: the catalogue table has no rows", scnCataloguePath))
	}
	return rows, problems
}

// scnSplitCells splits a table line into its trimmed cells. A pipe written as
// \| stays inside its cell, as in GitHub's Markdown tables.
func scnSplitCells(line string) []string {
	const escapedPipe = "\x00"
	line = strings.ReplaceAll(line, `\|`, escapedPipe)
	line = strings.TrimSuffix(strings.TrimPrefix(line, "|"), "|")
	cells := strings.Split(line, "|")
	for i, cell := range cells {
		cells[i] = strings.TrimSpace(strings.ReplaceAll(cell, escapedPipe, "|"))
	}
	return cells
}

// scnIsDelimiterRow reports whether cells are a delimiter row for
// scnColumns columns: hyphens, each cell optionally framed by colons.
func scnIsDelimiterRow(cells []string) bool {
	if len(cells) != scnColumns {
		return false
	}
	for _, cell := range cells {
		cell = strings.TrimSuffix(strings.TrimPrefix(cell, ":"), ":")
		if cell == "" || strings.Trim(cell, "-") != "" {
			return false
		}
	}
	return true
}

// scnCheckRows reports malformed and repeated IDs, unknown statuses, planned
// rows that name no milestone, and partial or built rows that have no Break
// it by note or no test.
func scnCheckRows(rows []scnRow) []error {
	var problems []error
	firstLine := make(map[string]int)
	for _, r := range rows {
		at := fmt.Sprintf("%s:%d: %s", scnCataloguePath, r.line, r.id)
		if !scnValidID(r.id) {
			problems = append(problems, fmt.Errorf("%s: malformed ID; want SC-nn, or SC-nn and one lowercase letter", at))
		}
		if first, ok := firstLine[r.id]; ok {
			problems = append(problems, fmt.Errorf("%s: duplicate ID, first at line %d", at, first))
		} else {
			firstLine[r.id] = r.line
		}
		switch r.status {
		case "planned":
			if !scnNamesMilestone(r.milestone) {
				problems = append(problems, fmt.Errorf("%s: planned row names no milestone", at))
			}
		case "partial", "built":
			if r.breakItBy == "" || r.breakItBy == scnPlaceholder {
				problems = append(problems, fmt.Errorf("%s: %s row has no Break it by note", at, r.status))
			}
			if r.tests == "" {
				problems = append(problems, fmt.Errorf("%s: %s row names no test", at, r.status))
			}
		default:
			problems = append(problems, fmt.Errorf("%s: unknown status %q; want planned, partial or built", at, r.status))
		}
	}
	return problems
}

// scnValidID reports whether id is SC-nn, or SC-nn and one lowercase letter.
func scnValidID(id string) bool {
	n, ok := strings.CutPrefix(id, "SC-")
	if !ok || len(n) < 2 || len(n) > 3 || !scnIsDigit(n[0]) || !scnIsDigit(n[1]) {
		return false
	}
	return len(n) == 2 || ('a' <= n[2] && n[2] <= 'z')
}

// scnNamesMilestone reports whether a Milestone cell starts with a milestone
// name such as M2.
func scnNamesMilestone(cell string) bool {
	n, ok := strings.CutPrefix(cell, "M")
	return ok && n != "" && scnIsDigit(n[0])
}

// scnIsDigit reports whether b is an ASCII digit.
func scnIsDigit(b byte) bool { return '0' <= b && b <= '9' }

// scnIsAlnum reports whether b is an ASCII letter or digit.
func scnIsAlnum(b byte) bool {
	return scnIsDigit(b) || ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
}

// scnCheckTests reports, for every row, each Tests entry that scnCheckEntry
// rejects.
func scnCheckTests(root string, rows []scnRow) []error {
	var problems []error
	docs := make(map[string]map[string]string) // package folder -> test function -> doc comment
	for _, r := range rows {
		if r.tests == "" {
			continue
		}
		for _, entry := range strings.Split(r.tests, ";") {
			if err := scnCheckEntry(root, r, entry, docs); err != nil {
				problems = append(problems, fmt.Errorf("%s:%d: %s: %w", scnCataloguePath, r.line, r.id, err))
			}
		}
	}
	return problems
}

// scnCheckEntry checks one Tests entry of row r: it must be a package folder
// relative to the module root and a test function name, the function must
// exist in that folder's _test.go files, and its doc comment must cite r's
// ID. docs caches each folder's functions and doc comments.
func scnCheckEntry(root string, r scnRow, entry string, docs map[string]map[string]string) error {
	fields := strings.Fields(entry)
	if len(fields) != 2 {
		return fmt.Errorf("malformed Tests entry %q; want \"<package folder> <TestName>\"", strings.TrimSpace(entry))
	}
	dir, name := fields[0], fields[1]
	if !filepath.IsLocal(filepath.FromSlash(dir)) {
		return fmt.Errorf("package folder %q is not relative to the module root", dir)
	}
	if !scnIsTestName(name) {
		return fmt.Errorf("%s is not a test function name", name)
	}
	funcs, ok := docs[dir]
	if !ok {
		var err error
		if funcs, err = scnTestFuncDocs(filepath.Join(root, filepath.FromSlash(dir))); err != nil {
			return err
		}
		docs[dir] = funcs
	}
	doc, ok := funcs[name]
	if !ok {
		return fmt.Errorf("no test function %s in %s", name, dir)
	}
	if !slices.Contains(scnCitedIDs(doc), r.id) {
		return fmt.Errorf("%s %s does not cite %s on a \"Scenario:\" line of its doc comment", dir, name, r.id)
	}
	return nil
}

// scnIsTestName reports whether go test runs a function of this name: a
// test, benchmark, fuzz test or example whose name, after that prefix, does
// not start with a lowercase letter (go help testfunc).
func scnIsTestName(name string) bool {
	for _, prefix := range []string{"Test", "Benchmark", "Fuzz", "Example"} {
		if rest, ok := strings.CutPrefix(name, prefix); ok {
			first, _ := utf8.DecodeRuneInString(rest)
			return rest == "" || !unicode.IsLower(first)
		}
	}
	return false
}

// scnTestFuncDocs parses the _test.go files in dir and returns the doc
// comment of each top-level function, by function name.
func scnTestFuncDocs(dir string) (map[string]string, error) {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil, fmt.Errorf("reading the package folder: %w", err)
	}
	docs := make(map[string]string)
	fset := token.NewFileSet()
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), "_test.go") {
			continue
		}
		f, err := parser.ParseFile(fset, filepath.Join(dir, e.Name()), nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			return nil, fmt.Errorf("parsing a test file: %w", err)
		}
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil {
				docs[fn.Name.Name] = fn.Doc.Text()
			}
		}
	}
	return docs, nil
}

// scnFindCitations returns every scenario ID cited on a comment line that
// begins "Scenario:" in the repository's _test.go files. Like the go tool,
// it skips the vendor folder at the root, testdata folders, and names that
// begin with a dot or an underscore. A file it cannot read or parse is a
// problem.
func scnFindCitations(root string) ([]scnCitation, []error) {
	var citations []scnCitation
	var problems []error
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			problems = append(problems, fmt.Errorf("walking the repository: %w", err))
			return nil
		case d.IsDir() && path != root && scnSkipDir(scnRel(root, path), d.Name()):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go"):
			return nil
		}
		f, err := parser.ParseFile(fset, path, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			problems = append(problems, fmt.Errorf("parsing a test file: %w", err))
			return nil
		}
		rel := scnRel(root, path)
		docOf := make(map[*ast.CommentGroup]string)
		for _, decl := range f.Decls {
			if fn, ok := decl.(*ast.FuncDecl); ok && fn.Recv == nil && fn.Doc != nil {
				docOf[fn.Doc] = fn.Name.Name
			}
		}
		for _, group := range f.Comments {
			for _, c := range group.List {
				first := fset.Position(c.Slash).Line
				for i, line := range scnCommentLines(c.Text) {
					for _, id := range scnCitedIDs(line) {
						citations = append(citations, scnCitation{
							at:  fmt.Sprintf("%s:%d", rel, first+i),
							id:  id,
							dir: filepath.ToSlash(filepath.Dir(rel)),
							fn:  docOf[group],
						})
					}
				}
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, fmt.Errorf("walking the repository: %w", err))
	}
	return citations, problems
}

// scnSkipDir reports whether the citation scan skips a folder, given its
// slash path from the module root and its name.
func scnSkipDir(rel, name string) bool {
	return rel == "vendor" || name == "testdata" || strings.HasPrefix(name, ".") || strings.HasPrefix(name, "_")
}

// scnRel returns path relative to root, with forward slashes.
func scnRel(root, path string) string {
	rel, err := filepath.Rel(root, path)
	if err != nil {
		return filepath.ToSlash(path)
	}
	return filepath.ToSlash(rel)
}

// scnCommentLines returns the text lines of one comment, without its // or
// /* */ markers.
func scnCommentLines(text string) []string {
	if body, ok := strings.CutPrefix(text, "//"); ok {
		return []string{body}
	}
	return strings.Split(strings.TrimSuffix(strings.TrimPrefix(text, "/*"), "*/"), "\n")
}

// scnCitedIDs returns the scenario IDs cited on the lines of text that begin
// with the word Scenario and a colon. Each ID is taken as written, "SC-" and
// the letters and digits after it, so a malformed citation such as SC-4
// comes back as it stands and finds no row.
func scnCitedIDs(text string) []string {
	var ids []string
	for _, line := range strings.Split(text, "\n") {
		rest, ok := strings.CutPrefix(strings.TrimSpace(line), "Scenario:")
		if !ok {
			continue
		}
		for {
			i := strings.Index(rest, "SC-")
			if i < 0 {
				break
			}
			rest = rest[i:]
			end := len("SC-")
			for end < len(rest) && scnIsAlnum(rest[end]) {
				end++
			}
			ids = append(ids, rest[:end])
			rest = rest[end:]
		}
	}
	return ids
}

// scnCheckCitations reports each citation whose scenario has no catalogue
// row or a planned one, and each citation in a test function's doc comment
// whose row does not name that function in its Tests cell.
func scnCheckCitations(citations []scnCitation, rows []scnRow) []error {
	byID := make(map[string]scnRow, len(rows))
	for _, r := range rows {
		byID[r.id] = r
	}
	var problems []error
	for _, c := range citations {
		r, ok := byID[c.id]
		switch {
		case !ok:
			problems = append(problems, fmt.Errorf("%s: cites %s, which has no row in %s", c.at, c.id, scnCataloguePath))
		case r.status == "planned":
			problems = append(problems, fmt.Errorf("%s: cites %s, whose row is planned; mark it partial or built and name the test in its Tests cell", c.at, c.id))
		case c.fn != "" && !scnRowNames(r, c.dir, c.fn):
			problems = append(problems, fmt.Errorf("%s: %s cites %s, but row %s does not name %s %s in its Tests cell", c.at, c.fn, c.id, c.id, c.dir, c.fn))
		}
	}
	return problems
}

// scnRowNames reports whether row r's Tests cell has the entry "dir name".
func scnRowNames(r scnRow, dir, name string) bool {
	for _, entry := range strings.Split(r.tests, ";") {
		if f := strings.Fields(entry); len(f) == 2 && f[0] == dir && f[1] == name {
			return true
		}
	}
	return false
}
