// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package archtest

import (
	"cmp"
	"fmt"
	"go/ast"
	"go/build"
	"go/parser"
	"go/token"
	"io/fs"
	"maps"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// The specification's path from the module root, the list of rules whose
// tests come in a later change, the title of the specification's change log
// (its section 13), and the bold words that begin the change log's bullets
// that retire numbers.
const (
	ruleSpecPath      = "docs/format-spec.md"
	ruleLaterPath     = "ci/rules-later.txt"
	ruleChangeLog     = "Change log"
	ruleRetiredBullet = "**Retired numbers.**"
	// ruleMilestone is the milestone being built. A line of the later list
	// names a later one, so a rule whose test this milestone owes cannot
	// hide there.
	ruleMilestone = 1
)

// ruleTargets are the systems CI builds and tests on. A test file that
// none of them builds never runs, so its citations count for nothing.
var ruleTargets = []struct{ goos, goarch string }{
	{"linux", "amd64"}, {"linux", "arm64"},
	{"darwin", "amd64"}, {"darwin", "arm64"},
	{"windows", "amd64"}, {"windows", "arm64"},
}

// ruleSpecPackages are the folders, from the module root, of the packages
// that implement the specification: every Test and Fuzz function in them
// cites at least one rule (design 11.1). A folder that does not exist yet
// has no tests to check, so it is skipped without a problem; that is the
// case of internal/specdecoder, the independent decoder, until it is
// written.
var ruleSpecPackages = []string{
	"internal/engine",
	"internal/format",
	"internal/seal",
	"internal/specdecoder",
	"internal/store",
	"internal/wire",
}

// ruleSpec is what the checks read from the specification: the line of the
// bullet that defines each rule, and the line of the change log that
// retires each retired number, by number.
type ruleSpec struct {
	rules   map[string]int
	retired map[string]int
}

// ruleLine is one "Rules:" comment line of a test file and the numbers it
// cites, each as written, such as F-012.
type ruleLine struct {
	at  string // module-relative file and line, such as internal/seal/aead_test.go:57
	ids []string
}

// ruleTest is one Test or Fuzz function of a _test.go file, with the
// "Rules:" lines of its doc comment.
type ruleTest struct {
	at    string // module-relative file and line of the declaration
	dir   string // module-relative package folder
	name  string
	lines []ruleLine
}

// ruleLater is one well-formed line of ci/rules-later.txt.
type ruleLater struct {
	line int // line number, counting from 1
	id   string
}

// TestRuleCoverage checks design 11.1 on the module: every rule of
// docs/format-spec.md is cited by a test or listed in ci/rules-later.txt
// with the milestone of its test and the reason it comes then; no listed
// rule already has a test; every number a test cites is a rule; and every
// Test and Fuzz function of a package that implements the specification
// cites a rule. ruleCheck lists the checks.
//
// Break it by: adding the line "F-001 M2 stale" to ci/rules-later.txt
// (F-001 has tests).
func TestRuleCoverage(t *testing.T) {
	for _, problem := range ruleCheckAll(scnModuleRoot(t)) {
		t.Error(problem)
	}
}

// TestRuleChecksCatchPlantedDefects plants one defect at a time in a small
// module in a temporary folder and requires ruleCheckAll to report it,
// while the unplanted module must pass. A check that stopped working would
// leave TestRuleCoverage green; this test turns red instead.
//
// Break it by: making ruleCheckCoverage return nil.
func TestRuleChecksCatchPlantedDefects(t *testing.T) {
	const spec, later, testFile = ruleSpecPath, ruleLaterPath, "internal/seal/seal_test.go"
	cases := []struct {
		name, file, from, to, want string
	}{
		{"unplanted module passes", "", "", "", ""},
		{"Rules line removed", testFile, "// Rules: F-001.\n", "", "F-001 is cited by no test"},
		{"test that cites no rule", testFile, ruleDemoHelper, ruleDemoHelper + "\nfunc TestBare(t *testing.T) {}\n", "TestBare, in internal/seal, which implements the specification, cites no rule"},
		{"fuzz target that cites no rule", testFile, ruleDemoHelper, ruleDemoHelper + "\nfunc FuzzBare(f *testing.F) {}\n", "FuzzBare, in internal/seal, which implements the specification, cites no rule"},
		{"citation of a number that is not a rule", testFile, "Rules: F-001.", "Rules: F-001, F-009.", "cites F-009, which is not a rule"},
		{"citation of a retired number", testFile, "Rules: F-001.", "Rules: F-001, F-003.", "cites F-003, which is retired"},
		{"malformed citation", testFile, "Rules: F-001.", "Rules: F-001, F-1.", "cites F-1, which is not a rule"},
		{"Rules line that cites nothing", testFile, "// Rules: F-001.\n", "// Rules: F-001.\n// Rules: none.\n", "cites no rule number"},
		{"Rules line on a helper", testFile, ruleDemoHelper, "// Rules: F-002.\n" + ruleDemoHelper, "counts only in the doc comment of a Test or Fuzz function"},
		{"stale line", later, ruleDemoLater, ruleDemoLater + "F-001 M2 stale.\n", "lists F-001, which TestOne"},
		{"listed number that is not a rule", later, ruleDemoLater, ruleDemoLater + "F-009 M2 no such rule.\n", "lists F-009, which is not a rule"},
		{"listed retired number", later, ruleDemoLater, ruleDemoLater + "F-003 M2 retired.\n", "lists F-003, which is retired"},
		{"listed rule with no reason", later, ruleDemoLaterLine, "F-004 M2", `want "F-nnn <milestone> <reason>"`},
		{"listed rule with no milestone", later, ruleDemoLaterLine, "F-004 soon, with the merge.", `"soon," is not a milestone`},
		{"rule listed twice", later, ruleDemoLater, ruleDemoLater + ruleDemoLaterLine + "\n", "F-004 is listed twice"},
		{"cited rule deleted", spec, "- **F-002** Two.\n", "", "cites F-002, which is not a rule"},
		{"number dropped without being retired", spec, "**F-004**", "**F-005**", "F-004 is neither a rule nor retired"},
		{"rule defined twice", spec, "- **F-004**", "- **F-002** Again.\n- **F-004**", "F-002 is defined twice"},
		{"retired number defined again", spec, "- **F-004**", "- **F-003** Back.\n- **F-004**", "F-003 is defined, but line"},
		{"malformed rule number", spec, "- **F-004**", "- **F-04**", "malformed rule number"},
		{"retired numbers outside the change log", spec, "## 13. Change log", "## 13. History", "F-003 is neither a rule nor retired"},
		{"specification with no rules", spec, ruleDemoRules, "", "defines no rules"},
		{"rule in a numbered list", spec, "- **F-004** Four.", "1. **F-004** Four.", "F-004 is written in bold outside a rule bullet"},
		{"rule in a table row", spec, "- **F-004** Four.", "- **F-004** Four.\n\n| **F-005** | a rule in a table |", "F-005 is written in bold outside a rule bullet"},
		{"citation in a file built on no system", ruleDemoParked, "", ruleDemoParkedTest, "counts for nothing"},
		{"listed line of the current milestone", later, ruleDemoLaterLine, "F-004 M1 its test comes now.", `"M1" is not a later milestone`},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			files := map[string]string{
				spec:                                     ruleDemoSpec,
				later:                                    ruleDemoLater,
				testFile:                                 ruleDemoTest,
				"internal/names/names_test.go":           ruleDemoOther,
				"internal/seal/testdata/skipped_test.go": ruleDemoSkipped,
				"vendor/example.com/v/v_test.go":         ruleDemoSkipped,
			}
			switch {
			case c.file == ruleDemoParked:
				files[c.file] = c.to
			case c.file != "":
				if !strings.Contains(files[c.file], c.from) {
					t.Fatalf("%s has no %q to replace, so nothing would be planted", c.file, c.from)
				}
				files[c.file] = strings.Replace(files[c.file], c.from, c.to, 1)
			}
			root := t.TempDir()
			for name, body := range files {
				p := filepath.Join(root, filepath.FromSlash(name))
				if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
					t.Fatal(err)
				}
			}
			problems := ruleCheckAll(root)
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

// TestRuleCheckSeesADeletedRule deletes, from a copy of the module's real
// specification, the bullet of the lowest-numbered rule a test cites, and
// requires ruleCheck, given the copy through its specText seam, to report
// that the test cites a number that is not a rule.
//
// Break it by: making ruleCheck read docs/format-spec.md under root and
// ignore specText.
func TestRuleCheckSeesADeletedRule(t *testing.T) {
	root := scnModuleRoot(t)
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(ruleSpecPath)))
	if err != nil {
		t.Fatalf("reading the specification: %v", err)
	}
	spec, _ := ruleParseSpec(string(data))
	tests, _ := ruleFindTests(root)
	cited := make(map[string]bool)
	for _, test := range tests {
		for _, line := range test.lines {
			for _, id := range line.ids {
				cited[id] = true
			}
		}
	}
	id := ""
	for _, r := range ruleSorted(spec.rules) {
		if cited[r] {
			id = r
			break
		}
	}
	if id == "" {
		t.Fatal("no test of the module cites a rule of the specification")
	}
	lines := strings.Split(string(data), "\n")
	deleted := strings.Join(slices.Delete(lines, spec.rules[id]-1, spec.rules[id]), "\n")
	want := "cites " + id + ", which is not a rule"
	problems := ruleCheck(root, deleted)
	for _, p := range problems {
		if strings.Contains(p.Error(), want) {
			t.Logf("with %s deleted from a copy of %s: %v", id, ruleSpecPath, p)
			return
		}
	}
	t.Errorf("with %s deleted from a copy of %s: want a problem containing %q, got %v", id, ruleSpecPath, want, problems)
}

// ruleDemoRules are the rules of ruleDemoSpec: F-003 is retired, so F-004
// follows F-002.
const ruleDemoRules = "- **F-001** One.\n- **F-002** Two.\n- **F-004** Four.\n"

// ruleDemoSpec is a small specification for
// TestRuleChecksCatchPlantedDefects. Its first bullet is bold but is not a
// rule.
const ruleDemoSpec = "# Specification\n\n- **Rules.** Each rule has a number.\n\n## 1. Rules\n\n" + ruleDemoRules +
	"\n## 13. Change log\n\n- **Draft 2.** Changes:\n  - **Retired numbers.** F-003 is no longer a rule.\n"

// ruleDemoLaterLine lists ruleDemoSpec's one rule that no test cites.
const ruleDemoLaterLine = "F-004 M2 its test comes with the merge."

// ruleDemoLater is the ci/rules-later.txt of the small module.
const ruleDemoLater = "# Rules whose tests come later.\n\n" + ruleDemoLaterLine + "\n"

// ruleDemoTest is a test file of a package that implements the
// specification: a test and a fuzz target that cite the rules no line of
// ruleDemoLater lists, and a helper.
const ruleDemoTest = `package seal

import "testing"

// TestOne stands in for a test of rule F-001.
// Rules: F-001.
// Break it by: deleting it.
func TestOne(t *testing.T) {}

// FuzzTwo stands in for a fuzz target of rule F-002.
// Rules: F-002.
// Break it by: deleting it.
func FuzzTwo(f *testing.F) {}

` + ruleDemoHelper

// ruleDemoHelper is the helper of ruleDemoTest, which is not a test.
const ruleDemoHelper = "// helper is not a test.\nfunc helper() {}\n"

// ruleDemoOther is a test outside the packages that implement the
// specification, which need not cite a rule.
const ruleDemoOther = `package names

import "testing"

// TestPlain checks no rule of the specification.
// Break it by: deleting it.
func TestPlain(t *testing.T) {}
`

// ruleDemoParked is a test file that a planted case adds, and
// ruleDemoParkedTest its body: a build line no system meets, and a test
// that cites a rule.
const (
	ruleDemoParked     = "internal/seal/parked_test.go"
	ruleDemoParkedTest = "//go:build ignore\n\npackage seal\n\nimport \"testing\"\n\n// TestParked cites a rule but is never built.\n// Rules: F-004.\n// Break it by: deleting it.\nfunc TestParked(t *testing.T) {}\n"
)

// ruleDemoSkipped is a test in a folder the go tool skips, so its citation
// of a number that is not a rule is never read.
const ruleDemoSkipped = `package skipped

import "testing"

// TestSkipped is never read.
// Rules: F-999.
// Break it by: deleting it.
func TestSkipped(t *testing.T) {}
`

// ruleCheckAll applies the rule-coverage checks to the module rooted at
// root, with the specification read from docs/format-spec.md.
func ruleCheckAll(root string) []error {
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(ruleSpecPath)))
	if err != nil {
		return []error{fmt.Errorf("reading the specification: %w", err)}
	}
	return ruleCheck(root, string(data))
}

// ruleCheck applies the rule-coverage checks of design 11.1 to the module
// rooted at root, with specText as the specification, and returns one
// problem per breach, naming the file and line at fault:
//   - the specification defines each rule once, in a bullet that begins with
//     its bold number, writes no bold rule number anywhere else, and every
//     number below the highest rule is a rule or retired in its change log,
//     never used again (ruleParseSpec);
//   - each line of ci/rules-later.txt is "F-nnn <milestone> <reason>", names
//     a milestone later than ruleMilestone and lists a rule once
//     (ruleParseLater);
//   - a "Rules:" line counts only in the doc comment of a Test or Fuzz
//     function, in a _test.go file outside vendor and testdata folders that
//     a system of ruleTargets builds (ruleFindTests);
//   - every number cited on a "Rules:" line is a rule, and every such line
//     cites one;
//   - every Test and Fuzz function of a package in ruleSpecPackages cites a
//     rule;
//   - every rule is cited by a test or listed in ci/rules-later.txt, and no
//     listed number is cited by a test or is not a rule (ruleCheckCoverage).
//
// Taking the specification's text rather than reading it is the seam
// through which TestRuleCheckSeesADeletedRule checks a changed copy.
func ruleCheck(root, specText string) []error {
	spec, problems := ruleParseSpec(specText)
	tests, walkProblems := ruleFindTests(root)
	problems = append(problems, walkProblems...)
	data, err := os.ReadFile(filepath.Join(root, filepath.FromSlash(ruleLaterPath)))
	if err != nil {
		problems = append(problems, fmt.Errorf("reading the list of rules whose tests come later: %w", err))
	}
	later, laterProblems := ruleParseLater(string(data))
	problems = append(problems, laterProblems...)
	return append(problems, ruleCheckCoverage(spec, tests, later)...)
}

// ruleParseSpec returns the rules the specification defines, each a bullet
// that begins with its bold number, such as "- **F-001** Every ...", and
// the numbers its change log retires: every number on a bullet of the
// section titled "Change log" that begins "**Retired numbers.**". A
// malformed rule number, a number defined twice, a retired number defined
// again, a number below the highest rule that is neither a rule nor
// retired, and a specification with no rules are problems.
func ruleParseSpec(text string) (ruleSpec, []error) {
	spec := ruleSpec{rules: make(map[string]int), retired: make(map[string]int)}
	var problems []error
	inChangeLog := false
	for i, line := range strings.Split(text, "\n") {
		if strings.HasPrefix(line, "# ") || strings.HasPrefix(line, "## ") {
			inChangeLog = strings.HasSuffix(strings.TrimSpace(line), ruleChangeLog)
			continue
		}
		at := fmt.Sprintf("%s:%d", ruleSpecPath, i+1)
		item, ok := ruleBulletText(line)
		for _, id := range ruleBoldNumbers(line) {
			if !ok || !strings.HasPrefix(item, "**"+id+"**") {
				problems = append(problems, fmt.Errorf("%s: %s is written in bold outside a rule bullet; a rule is a list item that begins \"- **F-nnn**\"", at, id))
			}
		}
		if !ok {
			continue
		}
		if inChangeLog && strings.HasPrefix(item, ruleRetiredBullet) {
			for _, id := range ruleIDsIn(item) {
				if !ruleValidID(id) {
					problems = append(problems, fmt.Errorf("%s: malformed retired number %q", at, id))
				} else if _, seen := spec.retired[id]; !seen {
					spec.retired[id] = i + 1
				}
			}
			continue
		}
		rest, ok := strings.CutPrefix(item, "**F-")
		if !ok {
			continue
		}
		num, _, closed := strings.Cut(rest, "**")
		id := "F-" + num
		switch first, defined := spec.rules[id]; {
		case !closed || !ruleValidID(id):
			problems = append(problems, fmt.Errorf("%s: malformed rule number; want a bullet that begins \"**F-nnn**\"", at))
		case defined:
			problems = append(problems, fmt.Errorf("%s: %s is defined twice, first at line %d", at, id, first))
		default:
			spec.rules[id] = i + 1
		}
	}
	for _, id := range ruleSorted(spec.retired) {
		if line, ok := spec.rules[id]; ok {
			problems = append(problems, fmt.Errorf("%s:%d: %s is defined, but line %d retires it; a retired number is never used again", ruleSpecPath, line, id, spec.retired[id]))
		}
	}
	ids := ruleSorted(spec.rules)
	if len(ids) == 0 {
		return spec, append(problems, fmt.Errorf("%s defines no rules; want bullets that begin with a bold rule number, such as \"- **F-001**\"", ruleSpecPath))
	}
	for n := 1; n < ruleNumber(ids[len(ids)-1]); n++ {
		id := fmt.Sprintf("F-%03d", n)
		_, isRule := spec.rules[id]
		_, isRetired := spec.retired[id]
		if !isRule && !isRetired {
			problems = append(problems, fmt.Errorf("%s: %s is neither a rule nor retired in its change log; a number leaves the rules only by being retired", ruleSpecPath, id))
		}
	}
	return spec, problems
}

// ruleBoldNumbers returns every rule number written in bold in line, such
// as **F-012**, as written.
func ruleBoldNumbers(line string) []string {
	var ids []string
	for rest := line; ; {
		i := strings.Index(rest, "**F-")
		if i < 0 {
			return ids
		}
		rest = rest[i+2:]
		num, after, ok := strings.Cut(rest, "**")
		if !ok {
			return ids
		}
		if strings.TrimLeft(num[2:], "0123456789") == "" && len(num) > 2 {
			ids = append(ids, num)
		}
		rest = after
	}
}

// whyNot says why id, which is not a rule, is not one: it is retired, or
// the specification does not define it.
func (s ruleSpec) whyNot(id string) string {
	if line, ok := s.retired[id]; ok {
		return fmt.Sprintf("which is retired (%s:%d)", ruleSpecPath, line)
	}
	return "which is not a rule of " + ruleSpecPath
}

// ruleBulletText returns the text of a Markdown list item after its "-" or
// "*" marker, and whether line is a list item.
func ruleBulletText(line string) (string, bool) {
	line = strings.TrimLeft(line, " \t")
	for _, marker := range []string{"- ", "* "} {
		if item, ok := strings.CutPrefix(line, marker); ok {
			return strings.TrimLeft(item, " "), true
		}
	}
	return "", false
}

// ruleIDsIn returns the rule numbers in text, each "F-" and the letters and
// digits after it, taken as written, so a malformed number such as F-12
// comes back as it stands and matches no rule. An "F-" inside a word, as in
// UTF-8, is not a number.
func ruleIDsIn(text string) []string {
	var ids []string
	for i := 0; i+len("F-") <= len(text); i++ {
		if !strings.HasPrefix(text[i:], "F-") || (i > 0 && scnIsAlnum(text[i-1])) {
			continue
		}
		end := i + len("F-")
		for end < len(text) && scnIsAlnum(text[end]) {
			end++
		}
		ids = append(ids, text[i:end])
		i = end - 1
	}
	return ids
}

// ruleValidID reports whether id is written as the specification numbers
// its rules: F- and three digits from 001, or four digits with no leading
// zero.
func ruleValidID(id string) bool {
	n, ok := strings.CutPrefix(id, "F-")
	if !ok || len(n) < 3 || len(n) > 4 || (len(n) == 4 && n[0] == '0') {
		return false
	}
	for i := range len(n) {
		if !scnIsDigit(n[i]) {
			return false
		}
	}
	return ruleNumber(id) >= 1
}

// ruleNumber returns the number of a rule number that ruleValidID accepts.
func ruleNumber(id string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(id, "F-"))
	return n
}

// ruleSorted returns the rule numbers that key m, in ascending order.
func ruleSorted(m map[string]int) []string {
	return slices.SortedFunc(maps.Keys(m), func(a, b string) int {
		return cmp.Compare(ruleNumber(a), ruleNumber(b))
	})
}

// ruleFindTests returns every Test and Fuzz function of the repository's
// _test.go files, with the "Rules:" lines of its doc comment. Like the go
// tool, it skips the folders scnSkipDir names. A "Rules:" line anywhere
// else in a test file, which would count for nothing, is a problem, as is a
// file it cannot read or parse.
func ruleFindTests(root string) ([]ruleTest, []error) {
	var tests []ruleTest
	var problems []error
	fset := token.NewFileSet()
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		switch {
		case err != nil:
			problems = append(problems, fmt.Errorf("walking the repository: %w", err))
			return nil
		case d.IsDir() && p != root && scnSkipDir(scnRel(root, p), d.Name()):
			return filepath.SkipDir
		case d.IsDir() || !strings.HasSuffix(d.Name(), "_test.go"):
			return nil
		}
		f, err := parser.ParseFile(fset, p, nil, parser.ParseComments|parser.SkipObjectResolution)
		if err != nil {
			problems = append(problems, fmt.Errorf("parsing a test file: %w", err))
			return nil
		}
		rel := scnRel(root, p)
		built, err := ruleBuilt(p)
		if err != nil {
			problems = append(problems, fmt.Errorf("reading the build constraints of %s: %w", rel, err))
			return nil
		}
		if !built {
			for _, group := range f.Comments {
				for _, line := range ruleLinesIn(fset, rel, group) {
					problems = append(problems, fmt.Errorf("%s: a \"Rules:\" line counts for nothing in a file that no system CI runs builds", line.at))
				}
			}
			return nil
		}
		docs := make(map[*ast.CommentGroup]bool)
		for _, decl := range f.Decls {
			fn, ok := decl.(*ast.FuncDecl)
			if !ok || fn.Recv != nil || !ruleIsTestOrFuzz(fn.Name.Name) {
				continue
			}
			test := ruleTest{
				at:   fmt.Sprintf("%s:%d", rel, fset.Position(fn.Pos()).Line),
				dir:  path.Dir(rel),
				name: fn.Name.Name,
			}
			if fn.Doc != nil {
				docs[fn.Doc] = true
				test.lines = ruleLinesIn(fset, rel, fn.Doc)
			}
			tests = append(tests, test)
		}
		for _, group := range f.Comments {
			if docs[group] {
				continue
			}
			for _, line := range ruleLinesIn(fset, rel, group) {
				problems = append(problems, fmt.Errorf("%s: a \"Rules:\" line counts only in the doc comment of a Test or Fuzz function; move it there", line.at))
			}
		}
		return nil
	})
	if err != nil {
		problems = append(problems, fmt.Errorf("walking the repository: %w", err))
	}
	return tests, problems
}

// ruleBuilt reports whether any system of ruleTargets builds the Go file at
// path, by its //go:build line and its file name's system and architecture
// suffixes, as the go tool decides.
func ruleBuilt(path string) (bool, error) {
	for _, target := range ruleTargets {
		ctx := build.Default
		ctx.GOOS, ctx.GOARCH, ctx.CgoEnabled = target.goos, target.goarch, true
		ok, err := ctx.MatchFile(filepath.Dir(path), filepath.Base(path))
		if err != nil || ok {
			return ok, err
		}
	}
	return false, nil
}

// ruleIsTestOrFuzz reports whether go test runs a function of this name as
// a test or a fuzz target. TestMain is neither: it runs the tests.
func ruleIsTestOrFuzz(name string) bool {
	return (strings.HasPrefix(name, "Test") || strings.HasPrefix(name, "Fuzz")) && name != "TestMain" && scnIsTestName(name)
}

// ruleLinesIn returns the "Rules:" lines of a comment group: the lines whose
// text begins with that word and a colon.
func ruleLinesIn(fset *token.FileSet, rel string, group *ast.CommentGroup) []ruleLine {
	var lines []ruleLine
	for _, c := range group.List {
		first := fset.Position(c.Slash).Line
		for i, text := range scnCommentLines(c.Text) {
			if rest, ok := strings.CutPrefix(strings.TrimSpace(text), "Rules:"); ok {
				lines = append(lines, ruleLine{at: fmt.Sprintf("%s:%d", rel, first+i), ids: ruleIDsIn(rest)})
			}
		}
	}
	return lines
}

// ruleParseLater returns the lines of ci/rules-later.txt, each "F-nnn
// <milestone> <reason>": a rule number, the milestone whose work brings its
// test, such as M2, and why it comes then. Blank lines and lines that
// begin with "#" are skipped. A line of another form and a rule listed
// twice are problems.
func ruleParseLater(text string) ([]ruleLater, []error) {
	var later []ruleLater
	var problems []error
	first := make(map[string]int)
	for i, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		at := fmt.Sprintf("%s:%d", ruleLaterPath, i+1)
		f := strings.Fields(line)
		switch firstAt, listed := first[f[0]]; {
		case len(f) < 3:
			problems = append(problems, fmt.Errorf("%s: want \"F-nnn <milestone> <reason>\", got %q", at, line))
		case !ruleIsMilestone(f[1]):
			problems = append(problems, fmt.Errorf("%s: %q is not a milestone; want M and a number, such as M2", at, f[1]))
		case ruleMilestoneNumber(f[1]) <= ruleMilestone:
			problems = append(problems, fmt.Errorf("%s: %q is not a later milestone; M%d is being built, so its rules need their tests now", at, f[1], ruleMilestone))
		case listed:
			problems = append(problems, fmt.Errorf("%s: %s is listed twice, first at line %d", at, f[0], firstAt))
		default:
			first[f[0]] = i + 1
			later = append(later, ruleLater{line: i + 1, id: f[0]})
		}
	}
	return later, problems
}

// ruleIsMilestone reports whether s names a milestone: M and a number.
func ruleIsMilestone(s string) bool {
	n, ok := strings.CutPrefix(s, "M")
	if !ok || n == "" {
		return false
	}
	for i := range len(n) {
		if !scnIsDigit(n[i]) {
			return false
		}
	}
	return true
}

// ruleMilestoneNumber returns the number of a milestone that
// ruleIsMilestone accepts.
func ruleMilestoneNumber(s string) int {
	n, _ := strconv.Atoi(strings.TrimPrefix(s, "M"))
	return n
}

// ruleCheckCoverage reports each cited number that is not a rule, each
// "Rules:" line that cites no number, each Test or Fuzz function of a
// package in ruleSpecPackages that cites no rule, each listed number that is
// not a rule or that a test already cites, and each rule that no test cites
// and no line of ci/rules-later.txt lists.
func ruleCheckCoverage(spec ruleSpec, tests []ruleTest, later []ruleLater) []error {
	var problems []error
	citedBy := make(map[string]string) // rule -> the first test that cites it
	for _, test := range tests {
		cites := 0
		for _, line := range test.lines {
			if len(line.ids) == 0 {
				problems = append(problems, fmt.Errorf("%s: the \"Rules:\" line of %s cites no rule number", line.at, test.name))
			}
			for _, id := range line.ids {
				cites++
				if _, ok := spec.rules[id]; !ok {
					problems = append(problems, fmt.Errorf("%s: %s cites %s, %s", line.at, test.name, id, spec.whyNot(id)))
				} else if _, ok := citedBy[id]; !ok {
					citedBy[id] = fmt.Sprintf("%s (%s)", test.name, line.at)
				}
			}
		}
		if cites == 0 && slices.Contains(ruleSpecPackages, test.dir) {
			problems = append(problems, fmt.Errorf("%s: %s, in %s, which implements the specification, cites no rule; add a \"Rules:\" line naming the rules it checks", test.at, test.name, test.dir))
		}
	}
	listed := make(map[string]bool)
	for _, l := range later {
		listed[l.id] = true
		at := fmt.Sprintf("%s:%d", ruleLaterPath, l.line)
		if _, ok := spec.rules[l.id]; !ok {
			problems = append(problems, fmt.Errorf("%s: lists %s, %s", at, l.id, spec.whyNot(l.id)))
		} else if by, ok := citedBy[l.id]; ok {
			problems = append(problems, fmt.Errorf("%s: lists %s, which %s already cites; remove the line", at, l.id, by))
		}
	}
	for _, id := range ruleSorted(spec.rules) {
		if _, ok := citedBy[id]; !ok && !listed[id] {
			problems = append(problems, fmt.Errorf("%s:%d: %s is cited by no test and is not in %s", ruleSpecPath, spec.rules[id], id, ruleLaterPath))
		}
	}
	return problems
}
