// Copyright 2026 DiMarco Technology Solutions Inc
//
// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

package archtest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"sort"
	"strconv"
	"strings"
	"testing"
)

// archTarget is one operating system and processor the CI builds for. The
// import graph differs between them (golang.org/x/sys/cpu is reached on
// Linux and Windows but not on macOS arm64), so the graph rules run for each.
type archTarget struct{ goos, goarch string }

func (t archTarget) String() string { return t.goos + "/" + t.goarch }

// archTargets returns the three CI systems of design 11.5.
func archTargets() []archTarget {
	return []archTarget{{"linux", "amd64"}, {"darwin", "arm64"}, {"windows", "amd64"}}
}

// archPackage is the part of go list -json output the rules read.
type archPackage struct {
	ImportPath string
	Standard   bool
	ForTest    string
	Imports    []string
	Deps       []string
	Module     *struct {
		Path string
		Main bool
	}
	Error      *struct{ Err string }
	DepsErrors []*struct{ Err string }
}

// archMain reports whether p belongs to the main module.
func (p *archPackage) archMain() bool { return p.Module != nil && p.Module.Main }

// archRules is the parsed edges.txt.
type archRules struct {
	order      []string        // design 5.2 layers, top to bottom
	edges      map[string]bool // "from -> to"
	thirdParty map[string]bool // allowed third-party packages
}

// archFile is one parsed .go file of the main module.
type archFile struct {
	rel     string // slash path relative to the module root
	dir     string // slash directory relative to the module root
	test    bool
	imports []string
	ast     *ast.File
}

// archModule is one require line of go.mod.
type archModule struct{ path, version string }

// archDepRow is one row of the "## Go modules" table in docs/dependencies.md.
type archDepRow struct{ path, version, status string }

// archRoot returns the module root, found with go env GOMOD.
func archRoot(t *testing.T) string {
	t.Helper()
	out := archGo(t, "", nil, "env", "GOMOD")
	gomod := strings.TrimSpace(string(out))
	if gomod == "" || gomod == os.DevNull {
		t.Fatal("go env GOMOD names no go.mod: run the tests inside the module")
	}
	return filepath.Dir(gomod)
}

// archGo runs the go command in dir with extra environment and returns its
// standard output, failing the test with standard error on any error.
func archGo(t *testing.T, dir string, env []string, args ...string) []byte {
	t.Helper()
	cmd := exec.Command("go", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		t.Fatalf("go %s: %v\n%s", strings.Join(args, " "), err, stderr.String())
	}
	return out
}

// archGraph lists every package that ./... and its tests reach on target,
// standard library included, as go list -deps -test -json reports it.
func archGraph(t *testing.T, root string, target archTarget) []archPackage {
	t.Helper()
	env := []string{
		"GOOS=" + target.goos, "GOARCH=" + target.goarch,
		"CGO_ENABLED=0", "GOFLAGS=-mod=vendor", "GOWORK=off",
	}
	out := archGo(t, root, env, "list", "-deps", "-test", "-json", "./...")
	var pkgs []archPackage
	dec := json.NewDecoder(bytes.NewReader(out))
	for {
		var p archPackage
		if err := dec.Decode(&p); errors.Is(err, io.EOF) {
			break
		} else if err != nil {
			t.Fatalf("%s: decoding go list output: %v", target, err)
		}
		if p.Error != nil {
			t.Fatalf("%s: go list: %s: %s", target, p.ImportPath, p.Error.Err)
		}
		for _, e := range p.DepsErrors {
			t.Fatalf("%s: go list: %s: %s", target, p.ImportPath, e.Err)
		}
		pkgs = append(pkgs, p)
	}
	if len(pkgs) == 0 {
		t.Fatalf("%s: go list reported no packages", target)
	}
	return pkgs
}

// archThirdParty reports whether an import path in edges.txt names a
// third-party package: its first element contains a dot, as a domain does.
func archThirdParty(p string) bool {
	first, _, _ := strings.Cut(p, "/")
	return strings.Contains(first, ".")
}

// archParseRules parses edges.txt.
func archParseRules(data []byte) (*archRules, error) {
	r := &archRules{edges: map[string]bool{}, thirdParty: map[string]bool{}}
	section := ""
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "#")
		line = strings.TrimSpace(line)
		switch {
		case line == "":
		case line == "order:" || line == "edges:" || line == "third-party:":
			section = line
		case section == "order:" && !strings.ContainsAny(line, " \t"):
			if slices.Contains(r.order, line) {
				return nil, fmt.Errorf("line %d: %q is in the order twice", n, line)
			}
			r.order = append(r.order, line)
		case section == "edges:":
			from, to, ok := strings.Cut(line, "->")
			from, to = strings.TrimSpace(from), strings.TrimSpace(to)
			if !ok || from == "" || to == "" || strings.ContainsAny(from+to, " \t") {
				return nil, fmt.Errorf("line %d: want \"from -> to\", got %q", n, line)
			}
			r.edges[from+" -> "+to] = true
		case section == "third-party:" && archThirdParty(line) && !strings.ContainsAny(line, " \t"):
			r.thirdParty[line] = true
		default:
			return nil, fmt.Errorf("line %d: %q does not belong in section %q", n, line, section)
		}
	}
	return r, sc.Err()
}

// archLoadRules reads and parses internal/archtest/edges.txt.
func archLoadRules(t *testing.T, root string) *archRules {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "internal", "archtest", "edges.txt"))
	if err != nil {
		t.Fatal(err)
	}
	r, err := archParseRules(data)
	if err != nil {
		t.Fatalf("internal/archtest/edges.txt: %v", err)
	}
	return r
}

// archOrderViolations checks that every edge between two of our packages
// goes downward in the design 5.2 order, and that third-party edges start
// at one of our packages and end at an allowed third-party package.
func archOrderViolations(r *archRules) []string {
	var v []string
	for edge := range r.edges {
		from, to, _ := strings.Cut(edge, " -> ")
		fromAt := slices.Index(r.order, from)
		if archThirdParty(from) {
			v = append(v, fmt.Sprintf("edge %q starts at a third-party package; list only our packages' imports", edge))
			continue
		}
		if archThirdParty(to) {
			if !r.thirdParty[to] {
				v = append(v, fmt.Sprintf("edge %q ends at a package not in the third-party: list", edge))
			}
			continue
		}
		toAt := slices.Index(r.order, to)
		switch {
		case fromAt < 0 || toAt < 0:
			v = append(v, fmt.Sprintf("edge %q names a package missing from the order: list", edge))
		case fromAt >= toAt:
			v = append(v, fmt.Sprintf("edge %q goes upward or sideways in the design 5.2 order", edge))
		}
	}
	sort.Strings(v)
	return v
}

// archReport fails t with one line per violation, if there are any.
func archReport(t *testing.T, rule string, v []string) {
	t.Helper()
	if len(v) > 0 {
		t.Errorf("%d violation(s) of %s:\n  %s", len(v), rule, strings.Join(v, "\n  "))
	}
}

// archScan parses every .go file of the main module and returns them with
// the file set that holds their positions: vendor, testdata,
// nested modules and folders starting with "." or "_" are skipped, as the go
// command skips them. Build constraints are ignored on purpose, so a file
// for one operating system is checked on every system.
func archScan(t *testing.T, root string) ([]archFile, *token.FileSet) {
	t.Helper()
	fset := token.NewFileSet()
	var files []archFile
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, p)
		if err != nil {
			return err
		}
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			name := d.Name()
			if rel == "vendor" || name == "testdata" || (rel != "." && (name[0] == '.' || name[0] == '_')) {
				return filepath.SkipDir
			}
			if _, err := os.Stat(filepath.Join(p, "go.mod")); err == nil && rel != "." {
				return filepath.SkipDir
			}
			return nil
		}
		if !strings.HasSuffix(rel, ".go") {
			return nil
		}
		src, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		f, err := parser.ParseFile(fset, rel, src, parser.SkipObjectResolution)
		if err != nil {
			return err
		}
		af := archFile{rel: rel, dir: path.Dir(rel), test: strings.HasSuffix(rel, "_test.go"), ast: f}
		for _, imp := range f.Imports {
			ip, err := strconv.Unquote(imp.Path.Value)
			if err != nil {
				return fmt.Errorf("%s: import %s: %w", rel, imp.Path.Value, err)
			}
			af.imports = append(af.imports, ip)
		}
		files = append(files, af)
		return nil
	})
	if err != nil {
		t.Fatalf("scanning the module source: %v", err)
	}
	if len(files) == 0 {
		t.Fatal("scanning the module source found no .go files")
	}
	return files, fset
}

// archUnder reports whether the slash path p is dir or inside it.
func archUnder(p, dir string) bool { return p == dir || strings.HasPrefix(p, dir+"/") }

// archGoMod is the part of go.mod the dependency rules read.
type archGoMod struct {
	module  string
	require []archModule // every require directive, direct and indirect
	refused []string     // each replace or exclude directive, as "go.mod line N: text"
}

// archParseGoMod reads go.mod by simple line rules: the module path, every
// require directive, and every replace and exclude directive, single or in a
// block. Other directives (go, toolchain, godebug and so on) are ignored.
func archParseGoMod(data []byte) (*archGoMod, error) {
	gm := &archGoMod{}
	block := "" // the directive whose "(" block is open
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line, _, _ := strings.Cut(sc.Text(), "//")
		f := strings.Fields(line)
		if len(f) == 0 {
			continue
		}
		directive, args := block, f
		switch {
		case block != "" && f[0] == ")":
			block = ""
			continue
		case block == "" && len(f) == 2 && f[1] == "(":
			block = f[0]
			continue
		case block == "":
			directive, args = f[0], f[1:]
		}
		switch directive {
		case "module":
			if len(args) == 1 {
				gm.module = strings.Trim(args[0], `"`)
			}
		case "require":
			if len(args) != 2 {
				return nil, fmt.Errorf("go.mod line %d: want \"path version\", got %q", n, strings.TrimSpace(line))
			}
			gm.require = append(gm.require, archModule{path: strings.Trim(args[0], `"`), version: args[1]})
		case "replace", "exclude":
			gm.refused = append(gm.refused, fmt.Sprintf("go.mod line %d: %s %s", n, directive, strings.Join(args, " ")))
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if gm.module == "" {
		return nil, errors.New("go.mod has no module line")
	}
	if block != "" {
		return nil, fmt.Errorf("go.mod: %s block is not closed", block)
	}
	return gm, nil
}

// archLoadGoMod reads and parses the module's go.mod.
func archLoadGoMod(t *testing.T, root string) *archGoMod {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(root, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	gm, err := archParseGoMod(data)
	if err != nil {
		t.Fatal(err)
	}
	return gm
}

// archVendored returns the package lines of vendor/modules.txt and each of
// its lines that records a module replacement ("=>"), which the dependency
// rules refuse.
func archVendored(data []byte) (pkgs, replaced []string) {
	for _, line := range strings.Split(string(data), "\n") {
		switch line = strings.TrimSpace(line); {
		case line == "":
		case strings.HasPrefix(line, "#"):
			if strings.Contains(line, "=>") {
				replaced = append(replaced, line)
			}
		default:
			pkgs = append(pkgs, line)
		}
	}
	return pkgs, replaced
}

// archDependencyRows returns the rows of the table under the heading
// "## Go modules" in docs/dependencies.md: header and separator rows are
// skipped, cells are trimmed and code backticks removed.
func archDependencyRows(data []byte) ([]archDepRow, error) {
	var rows []archDepRow
	in, header, found := false, false, false
	sc := bufio.NewScanner(bytes.NewReader(data))
	for n := 1; sc.Scan(); n++ {
		line := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(line, "#") {
			in = line == "## Go modules"
			found = found || in
			header = true
			continue
		}
		if !in || !strings.HasPrefix(line, "|") {
			continue
		}
		cells := strings.Split(strings.Trim(line, "|"), "|")
		for i, c := range cells {
			cells[i] = strings.TrimSpace(strings.ReplaceAll(c, "`", ""))
		}
		if header {
			header = false
			continue
		}
		if strings.Trim(strings.Join(cells, ""), "-: ") == "" {
			continue
		}
		if len(cells) < 3 {
			return nil, fmt.Errorf("line %d: want at least three cells, got %q", n, line)
		}
		rows = append(rows, archDepRow{path: cells[0], version: cells[1], status: cells[2]})
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if !found {
		return nil, errors.New(`no "## Go modules" heading`)
	}
	return rows, nil
}

// archDependencyViolations compares go.mod's requirements with the rows of
// docs/dependencies.md (design 11.5: a test fails if go.mod changes without
// a matching entry).
func archDependencyViolations(mods []archModule, rows []archDepRow) []string {
	var v []string
	byPath := map[string]archDepRow{}
	for _, r := range rows {
		if _, dup := byPath[r.path]; dup {
			v = append(v, fmt.Sprintf("%s has more than one row", r.path))
		}
		byPath[r.path] = r
	}
	inMod := map[string]bool{}
	for _, m := range mods {
		inMod[m.path] = true
		r, ok := byPath[m.path]
		switch {
		case !ok:
			v = append(v, fmt.Sprintf("go.mod requires %s %s but docs/dependencies.md has no row for it", m.path, m.version))
		case r.version != m.version:
			v = append(v, fmt.Sprintf("go.mod requires %s %s but its row says version %q", m.path, m.version, r.version))
		case !strings.HasPrefix(r.status, "required"):
			v = append(v, fmt.Sprintf("go.mod requires %s but its row's status is %q, not \"required…\"", m.path, r.status))
		}
	}
	for _, r := range rows {
		if !inMod[r.path] && strings.HasPrefix(r.status, "required") {
			v = append(v, fmt.Sprintf("docs/dependencies.md says %s is required but go.mod does not require it", r.path))
		}
	}
	sort.Strings(v)
	return v
}

// archTestOnlyViolations returns each use, in one non-test file, of an
// identifier starting with "TestOnly" (design D2: only tests can lower the
// Argon2id floor). Only the names in the file's own top-level declarations
// are exempt, so the declaring file cannot use its own TestOnly name either,
// and a local declaration of the same spelling hides nothing.
func archTestOnlyViolations(fset *token.FileSet, f *ast.File) []string {
	declaring := map[*ast.Ident]bool{}
	for _, d := range f.Decls {
		switch d := d.(type) {
		case *ast.FuncDecl:
			declaring[d.Name] = true
		case *ast.GenDecl:
			for _, s := range d.Specs {
				switch s := s.(type) {
				case *ast.TypeSpec:
					declaring[s.Name] = true
				case *ast.ValueSpec:
					for _, n := range s.Names {
						declaring[n] = true
					}
				}
			}
		}
	}
	var v []string
	ast.Inspect(f, func(n ast.Node) bool {
		if id, ok := n.(*ast.Ident); ok && strings.HasPrefix(id.Name, "TestOnly") && !declaring[id] {
			v = append(v, fmt.Sprintf("%s uses %s", fset.Position(id.Pos()), id.Name))
		}
		return true
	})
	return v
}

// archImportNames maps each name a file uses for an import to its path.
func archImportNames(f *ast.File) map[string]string {
	names := map[string]string{}
	for _, imp := range f.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := path.Base(p)
		if imp.Name != nil {
			name = imp.Name.Name
		}
		names[name] = p
	}
	return names
}

// TestArchEdgesFile checks that edges.txt parses and that every allowed edge
// between our packages goes downward in design 5.2's order, so the table
// cannot quietly allow a cycle or an upward import.
//
// Break it by: adding "internal/seal -> internal/engine" to the edges:
// section of edges.txt (an upward edge).
func TestArchEdgesFile(t *testing.T) {
	r := archLoadRules(t, archRoot(t))
	archReport(t, "the design 5.2 order in edges.txt", archOrderViolations(r))
}

// TestArchAllowedEdges builds the import graph with go list -deps for
// Linux, macOS and Windows and fails on any import, by a non-test file of
// one of our packages, of another of our packages or of a third-party
// package that edges.txt does not list (design 5.2). It also fails on an
// allowed edge no package uses, so the table stays exact.
//
// Break it by: adding `_ "github.com/alexdimarco/cloudcrypt/internal/names"`
// to an import block in internal/tree, or deleting a line from edges:.
func TestArchAllowedEdges(t *testing.T) {
	root := archRoot(t)
	rules := archLoadRules(t, root)
	module := archLoadGoMod(t, root).module
	seen := map[string][]string{} // edge -> targets it was seen on
	for _, target := range archTargets() {
		pkgs := archGraph(t, root, target)
		byPath := map[string]*archPackage{}
		for i := range pkgs {
			if pkgs[i].ForTest == "" {
				byPath[pkgs[i].ImportPath] = &pkgs[i]
			}
		}
		for _, p := range pkgs {
			if !p.archMain() || p.ForTest != "" || strings.HasSuffix(p.ImportPath, ".test") {
				continue
			}
			from := strings.TrimPrefix(p.ImportPath, module+"/")
			for _, imp := range p.Imports {
				dep, ok := byPath[imp]
				if !ok {
					t.Fatalf("%s: %s imports %s, which go list did not report", target, p.ImportPath, imp)
				}
				if dep.Standard {
					continue
				}
				to := imp
				if dep.archMain() {
					to = strings.TrimPrefix(imp, module+"/")
				}
				edge := from + " -> " + to
				seen[edge] = append(seen[edge], target.String())
			}
		}
	}
	var v []string
	for edge, targets := range seen {
		if !rules.edges[edge] {
			v = append(v, fmt.Sprintf("%q (on %s) is not in internal/archtest/edges.txt; add it only if design 5.2 allows it", edge, strings.Join(targets, ", ")))
		}
	}
	for edge := range rules.edges {
		if len(seen[edge]) == 0 {
			v = append(v, fmt.Sprintf("%q is in internal/archtest/edges.txt but no package imports it on any system; remove the line", edge))
		}
	}
	sort.Strings(v)
	archReport(t, "the allowed edges (design 5.2)", v)
}

// TestArchThirdPartyAllowlist fails when any third-party package anywhere in
// the dependency graph of Linux, macOS or Windows, tests included, is not in
// the third-party: list of edges.txt, and when that list differs from the
// packages vendor/modules.txt names, or when vendor/modules.txt records a
// replaced module (design 11.5, T4).
//
// Break it by: deleting "golang.org/x/sys/cpu" from the third-party: list
// (the Linux and Windows graphs reach it), vendoring a new package, or
// appending " => ../fork" to a "# golang.org/x/crypto" line of
// vendor/modules.txt.
func TestArchThirdPartyAllowlist(t *testing.T) {
	root := archRoot(t)
	rules := archLoadRules(t, root)
	var v []string
	for _, target := range archTargets() {
		for _, p := range archGraph(t, root, target) {
			if !p.Standard && !p.archMain() && !rules.thirdParty[p.ImportPath] {
				v = append(v, fmt.Sprintf("%s: third-party package %s is not in the third-party: list of internal/archtest/edges.txt", target, p.ImportPath))
			}
		}
	}
	data, err := os.ReadFile(filepath.Join(root, "vendor", "modules.txt"))
	if err != nil {
		t.Fatal(err)
	}
	pkgs, replaced := archVendored(data)
	vendored := map[string]bool{}
	for _, p := range pkgs {
		vendored[p] = true
		if !rules.thirdParty[p] {
			v = append(v, fmt.Sprintf("vendor/modules.txt vendors %s but the third-party: list does not allow it", p))
		}
	}
	for _, line := range replaced {
		v = append(v, fmt.Sprintf("vendor/modules.txt records a replacement, %q; no module may be replaced", line))
	}
	for p := range rules.thirdParty {
		if !vendored[p] {
			v = append(v, fmt.Sprintf("the third-party: list allows %s but vendor/modules.txt does not vendor it; remove the line", p))
		}
	}
	sort.Strings(v)
	archReport(t, "the third-party allowlist (design 11.5)", v)
}

// TestArchNetHTTPOnlyInUI fails when any .go file outside cmd/cloudcrypt-ui,
// test files included, imports net/http or a package under net/http/
// (design T3: only the page helper serves HTTP).
//
// Break it by: adding `_ "net/http"` to an import block in internal/agent.
func TestArchNetHTTPOnlyInUI(t *testing.T) {
	var v []string
	files, _ := archScan(t, archRoot(t))
	for _, f := range files {
		for _, imp := range f.imports {
			if archUnder(imp, "net/http") && !archUnder(f.dir, "cmd/cloudcrypt-ui") {
				v = append(v, fmt.Sprintf("%s imports %s; only cmd/cloudcrypt-ui may", f.rel, imp))
			}
		}
	}
	archReport(t, "design T3 (net/http only in cmd/cloudcrypt-ui)", v)
}

// archNetHTTPLinked returns, for each non-test package of the main module
// outside cmd/cloudcrypt-ui, a violation if net/http or a package under it
// is among its dependencies, however indirectly (design decision 4 and T3:
// the core links no web server). Test variants are left to
// TestArchNetHTTPOnlyInUI, which reads test files' own imports.
func archNetHTTPLinked(pkgs []archPackage, module string) []string {
	var v []string
	for _, p := range pkgs {
		rel := strings.TrimPrefix(p.ImportPath, module+"/")
		if !p.archMain() || p.ForTest != "" || strings.HasSuffix(p.ImportPath, ".test") || archUnder(rel, "cmd/cloudcrypt-ui") {
			continue
		}
		for _, d := range p.Deps {
			if archUnder(d, "net/http") {
				v = append(v, fmt.Sprintf("%s links %s; only cmd/cloudcrypt-ui may", rel, d))
				break
			}
		}
	}
	return v
}

// TestArchNetHTTPNotLinked builds the dependency graph with go list -deps
// for Linux, macOS and Windows and fails when a non-test package of ours
// outside cmd/cloudcrypt-ui depends on net/http or a package under it,
// directly or through another package such as expvar or net/rpc (design
// decision 4 and T3).
//
// Break it by: adding `_ "expvar"` to an import block in a non-test file of
// internal/agent.
func TestArchNetHTTPNotLinked(t *testing.T) {
	root := archRoot(t)
	module := archLoadGoMod(t, root).module
	var v []string
	for _, target := range archTargets() {
		for _, line := range archNetHTTPLinked(archGraph(t, root, target), module) {
			v = append(v, target.String()+": "+line)
		}
	}
	sort.Strings(v)
	archReport(t, "design T3 (net/http linked only into cmd/cloudcrypt-ui)", v)
}

// TestArchNetHTTPLinked checks archNetHTTPLinked on a synthetic graph: an
// indirect net/http dependency and a net/http/... one are caught; the UI
// helper, test variants, test mains and other modules' packages are not.
//
// Break it by: making archNetHTTPLinked read Imports instead of Deps.
func TestArchNetHTTPLinked(t *testing.T) {
	type mod = struct {
		Path string
		Main bool
	}
	ours, theirs := &mod{"m", true}, &mod{"x.example/y", false}
	pkgs := []archPackage{
		{ImportPath: "m/internal/agent", Imports: []string{"expvar"}, Deps: []string{"expvar", "net/http"}, Module: ours},
		{ImportPath: "m/internal/seal", Deps: []string{"net/http/httptrace"}, Module: ours},
		{ImportPath: "m/internal/names", Deps: []string{"net/httpx"}, Module: ours},
		{ImportPath: "m/cmd/cloudcrypt-ui", Deps: []string{"net/http"}, Module: ours},
		{ImportPath: "m/internal/tree", ForTest: "m/internal/tree", Deps: []string{"net/http"}, Module: ours},
		{ImportPath: "m/internal/tree.test", Deps: []string{"net/http"}, Module: ours},
		{ImportPath: "x.example/y", Deps: []string{"net/http"}, Module: theirs},
	}
	want := []string{
		"internal/agent links net/http; only cmd/cloudcrypt-ui may",
		"internal/seal links net/http/httptrace; only cmd/cloudcrypt-ui may",
	}
	if got := archNetHTTPLinked(pkgs, "m"); !slices.Equal(got, want) {
		t.Errorf("got %q, want %q", got, want)
	}
}

// TestArchProcessesOnlyInSpawn fails when a non-test file outside
// internal/platform/spawn imports os/exec, or calls os.StartProcess,
// syscall.StartProcess, syscall.ForkExec or syscall.Exec (design T4: spawn
// is the only code allowed to start a process).
//
// Break it by: adding `_ "os/exec"` to an import block in internal/mirror,
// or a call to os.StartProcess in a non-test file of internal/store.
func TestArchProcessesOnlyInSpawn(t *testing.T) {
	starters := map[string]bool{
		"os.StartProcess": true, "syscall.StartProcess": true,
		"syscall.ForkExec": true, "syscall.Exec": true,
	}
	files, fset := archScan(t, archRoot(t))
	var v []string
	for _, f := range files {
		if f.test || archUnder(f.dir, "internal/platform/spawn") {
			continue
		}
		if slices.Contains(f.imports, "os/exec") {
			v = append(v, fmt.Sprintf("%s imports os/exec; only internal/platform/spawn may", f.rel))
		}
		names := archImportNames(f.ast)
		ast.Inspect(f.ast, func(n ast.Node) bool {
			sel, ok := n.(*ast.SelectorExpr)
			if !ok {
				return true
			}
			if x, ok := sel.X.(*ast.Ident); ok && starters[names[x.Name]+"."+sel.Sel.Name] {
				v = append(v, fmt.Sprintf("%s calls %s.%s; only internal/platform/spawn may start a process", fset.Position(sel.Pos()), names[x.Name], sel.Sel.Name))
			}
			return true
		})
	}
	archReport(t, "design T4 (processes only through internal/platform/spawn)", v)
}

// TestArchNoCgo fails when any .go file of the main module, test files and
// every build constraint included, imports "C", or when a C, C++,
// Objective-C or SWIG source file sits in the module (decision 4: no cgo in
// the core).
//
// Break it by: adding `import "C"` to a file in internal/names, or an empty
// internal/names/x.c file.
func TestArchNoCgo(t *testing.T) {
	root := archRoot(t)
	var v []string
	files, _ := archScan(t, root)
	for _, f := range files {
		if slices.Contains(f.imports, "C") {
			v = append(v, fmt.Sprintf("%s imports \"C\"; cgo is not allowed in the core (decision 4)", f.rel))
		}
	}
	cExt := []string{".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp", ".hxx", ".m", ".f", ".swig", ".swigcxx"}
	err := filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if rel == "vendor" || (rel != "." && (d.Name()[0] == '.' || d.Name()[0] == '_')) {
				return filepath.SkipDir
			}
			return nil
		}
		if slices.Contains(cExt, strings.ToLower(path.Ext(rel))) {
			v = append(v, fmt.Sprintf("%s is a C-family source file; cgo is not allowed in the core (decision 4)", rel))
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	archReport(t, "decision 4 (no cgo)", v)
}

// TestArchSimOnlyInTests fails when a non-test file outside internal/sim
// imports internal/sim or a package under it (design 5.2: sim is test-only).
//
// Break it by: adding `_ "github.com/alexdimarco/cloudcrypt/internal/sim"`
// to an import block in a non-test file of internal/engine.
func TestArchSimOnlyInTests(t *testing.T) {
	root := archRoot(t)
	module := archLoadGoMod(t, root).module
	var v []string
	files, _ := archScan(t, root)
	for _, f := range files {
		if f.test || archUnder(f.dir, "internal/sim") {
			continue
		}
		for _, imp := range f.imports {
			if archUnder(imp, module+"/internal/sim") {
				v = append(v, fmt.Sprintf("%s imports %s; only _test.go files may", f.rel, imp))
			}
		}
	}
	archReport(t, "design 5.2 (internal/sim is test-only)", v)
}

// TestArchTreePure fails when a non-test file of internal/tree imports os,
// io/fs, path/filepath, syscall or time (M2 tree layout, decision L-13):
// the merge does no I/O of its own and reads no clock, and reads and
// appends its history only through the Store the engine passes in, as
// Encode writes through an io.Writer. It also fails when the folder holds
// no non-test Go file, so a moved package cannot pass unseen.
//
// Break it by: adding `_ "time"` to an import block of a non-test file of
// internal/tree.
func TestArchTreePure(t *testing.T) {
	forbidden := []string{"os", "io/fs", "path/filepath", "syscall", "time"}
	files, _ := archScan(t, archRoot(t))
	var v []string
	seen := 0
	for _, f := range files {
		if f.test || f.dir != "internal/tree" {
			continue
		}
		seen++
		for _, imp := range f.imports {
			if slices.Contains(forbidden, imp) {
				v = append(v, fmt.Sprintf("%s imports %s; the tree does no I/O of its own and reads no clock", f.rel, imp))
			}
		}
	}
	if seen == 0 {
		v = append(v, "internal/tree holds no non-test .go file")
	}
	archReport(t, "layout decision L-13 (internal/tree does no I/O and reads no clock)", v)
}

// TestArchSpecDecoderIndependent fails when any .go file of
// internal/specdecoder, the independent decoder, imports a package of this
// module: it is written from docs/format-spec.md alone, so it shares no code
// with the reference decoder it checks (F-153; design 6.9). Its imports
// allowed by the third-party list, such as golang.org/x/crypto, are not
// this module's. It also fails when the folder holds no Go file, so a
// renamed decoder cannot pass unseen.
// Rules: F-153.
// Break it by: adding `_ "github.com/alexdimarco/cloudcrypt/internal/format"`
// to an import block of internal/specdecoder/decoder_test.go.
func TestArchSpecDecoderIndependent(t *testing.T) {
	root := archRoot(t)
	module := archLoadGoMod(t, root).module
	files, _ := archScan(t, root)
	var v []string
	seen := 0
	for _, f := range files {
		if !archUnder(f.dir, "internal/specdecoder") {
			continue
		}
		seen++
		for _, imp := range f.imports {
			if archUnder(imp, module) {
				v = append(v, fmt.Sprintf("%s imports %s; the independent decoder may import nothing from this module", f.rel, imp))
			}
		}
	}
	if seen == 0 {
		v = append(v, "internal/specdecoder holds no .go file; the independent decoder is missing")
	}
	archReport(t, "F-153 (the independent decoder imports nothing from this module)", v)
}

// TestArchTestOnlyIdentifiers fails when a non-test .go file uses an
// identifier whose name starts with "TestOnly", including the file that
// declares it; only the declaration itself is allowed (design D2: only tests
// can lower the Argon2id floor through seal.TestOnlyFloor).
//
// Break it by: adding `var _ = TestOnlyFloor(8, 1)` to any non-test file of
// internal/seal, the declaring file included.
func TestArchTestOnlyIdentifiers(t *testing.T) {
	files, fset := archScan(t, archRoot(t))
	var v []string
	for _, f := range files {
		if !f.test {
			v = append(v, archTestOnlyViolations(fset, f.ast)...)
		}
	}
	archReport(t, "design D2 (TestOnly identifiers only in tests)", v)
}

// TestArchDependenciesDoc fails when go.mod and the "## Go modules" table of
// docs/dependencies.md disagree: a required module with no row, a different
// version or a status not beginning "required"; or a "required" row that
// go.mod does not require (design 11.5). It also fails on any replace or
// exclude directive in go.mod, which could swap a module's source or
// version without touching its require line.
//
// Break it by: changing the version cell of golang.org/x/sys in
// docs/dependencies.md, adding a require line to go.mod, or adding
// "replace golang.org/x/crypto => ../fork" to go.mod.
func TestArchDependenciesDoc(t *testing.T) {
	root := archRoot(t)
	gm := archLoadGoMod(t, root)
	data, err := os.ReadFile(filepath.Join(root, "docs", "dependencies.md"))
	if err != nil {
		t.Fatalf("design 11.5 needs docs/dependencies.md: %v", err)
	}
	rows, err := archDependencyRows(data)
	if err != nil {
		t.Fatalf("docs/dependencies.md: %v", err)
	}
	v := archDependencyViolations(gm.require, rows)
	for _, d := range gm.refused {
		v = append(v, d+": go.mod may hold no replace or exclude directive (docs/dependencies.md, Policy)")
	}
	archReport(t, "design 11.5 (go.mod matches docs/dependencies.md)", v)
}

// TestArchParseGoMod checks the go.mod line rules: single and block
// require directives, indirect comments, and the recording of every replace
// and exclude directive, single or in a block, which the dependency rules
// refuse.
//
// Break it by: making archParseGoMod skip lines inside a require block, or
// stop recording replace directives.
func TestArchParseGoMod(t *testing.T) {
	src := []byte(`module example.com/m // the module

go 1.26.0

toolchain go1.27.2

require golang.org/x/crypto v0.60.0

require (
	golang.org/x/sys v0.50.0 // indirect
	"golang.org/x/text" v0.30.0
)

replace example.com/old => example.com/new v1.0.0

replace (
	golang.org/x/crypto => ../fork // a local folder
)

exclude golang.org/x/sys v0.49.0
`)
	gm, err := archParseGoMod(src)
	if err != nil {
		t.Fatal(err)
	}
	want := []archModule{
		{"golang.org/x/crypto", "v0.60.0"},
		{"golang.org/x/sys", "v0.50.0"},
		{"golang.org/x/text", "v0.30.0"},
	}
	if gm.module != "example.com/m" || !slices.Equal(gm.require, want) {
		t.Errorf("got %q %v, want %q %v", gm.module, gm.require, "example.com/m", want)
	}
	wantRefused := []string{
		"go.mod line 14: replace example.com/old => example.com/new v1.0.0",
		"go.mod line 17: replace golang.org/x/crypto => ../fork",
		"go.mod line 20: exclude golang.org/x/sys v0.49.0",
	}
	if !slices.Equal(gm.refused, wantRefused) {
		t.Errorf("refused directives: got %q, want %q", gm.refused, wantRefused)
	}
	for _, bad := range []string{"go 1.26\n", "module m\nrequire (\na v1\n", "module m\nrequire a\n", "module m\nreplace (\na => b\n"} {
		if _, err := archParseGoMod([]byte(bad)); err == nil {
			t.Errorf("archParseGoMod(%q) gave no error", bad)
		}
	}
}

// TestArchVendored checks that archVendored lists the package lines of
// vendor/modules.txt and returns every line that records a replacement.
//
// Break it by: making archVendored skip every line starting with "#".
func TestArchVendored(t *testing.T) {
	src := []byte("# golang.org/x/crypto v0.60.0 => ../fork\n## explicit; go 1.26.0\n" +
		"golang.org/x/crypto/argon2\n# golang.org/x/sys v0.50.0\n## explicit\ngolang.org/x/sys/cpu\n" +
		"# golang.org/x/crypto => ../fork\n")
	pkgs, replaced := archVendored(src)
	if want := []string{"golang.org/x/crypto/argon2", "golang.org/x/sys/cpu"}; !slices.Equal(pkgs, want) {
		t.Errorf("packages: got %q, want %q", pkgs, want)
	}
	want := []string{"# golang.org/x/crypto v0.60.0 => ../fork", "# golang.org/x/crypto => ../fork"}
	if !slices.Equal(replaced, want) {
		t.Errorf("replacements: got %q, want %q", replaced, want)
	}
}

// TestArchDependencyRows checks that only the table under "## Go modules"
// is read, without its header and separator rows, with backticks removed.
//
// Break it by: making archDependencyRows keep the header row, or read the
// table under another heading.
func TestArchDependencyRows(t *testing.T) {
	src := []byte("# Dependencies\n\n## Go toolchain\n\n| a | b | c |\n|---|---|---|\n| go | 1.26.0 | required |\n\n" +
		"## Go modules\n\n| Module | Version | Status | Reason |\n| --- | :---: | --- | --- |\n" +
		"| `golang.org/x/crypto` | v0.60.0 | required (direct) | Argon2id |\n" +
		"| golang.org/x/text | v0.30.0 | allowed, not yet required | NFC |\n\n## Exit plans\n\n| x | y | z |\n|---|---|---|\n| q | r | required |\n")
	rows, err := archDependencyRows(src)
	if err != nil {
		t.Fatal(err)
	}
	want := []archDepRow{
		{"golang.org/x/crypto", "v0.60.0", "required (direct)"},
		{"golang.org/x/text", "v0.30.0", "allowed, not yet required"},
	}
	if !slices.Equal(rows, want) {
		t.Errorf("got %v, want %v", rows, want)
	}
	if _, err := archDependencyRows([]byte("# Dependencies\n")); err == nil {
		t.Error("a file with no \"## Go modules\" heading gave no error")
	}
}

// TestArchDependencyViolations checks each way go.mod and the dependency
// table can disagree, and that an agreeing pair passes.
//
// Break it by: removing the version comparison from archDependencyViolations.
func TestArchDependencyViolations(t *testing.T) {
	mods := []archModule{{"a.example/x", "v1.0.0"}, {"a.example/y", "v2.0.0"}}
	ok := []archDepRow{{"a.example/x", "v1.0.0", "required"}, {"a.example/y", "v2.0.0", "required (indirect)"}, {"a.example/z", "v0.1.0", "allowed, not yet required"}}
	if v := archDependencyViolations(mods, ok); len(v) != 0 {
		t.Errorf("agreeing go.mod and table gave %v", v)
	}
	cases := []struct {
		name string
		mods []archModule
		rows []archDepRow
		want string
	}{
		{"no row", mods, ok[1:], "has no row"},
		{"version", mods, []archDepRow{{"a.example/x", "v1.0.1", "required"}, ok[1]}, `says version "v1.0.1"`},
		{"allowed but required", append(mods, archModule{"a.example/z", "v0.1.0"}), ok, `status is "allowed, not yet required"`},
		{"stale required row", mods[:1], ok, "go.mod does not require it"},
		{"duplicate row", mods, append(ok, ok[0]), "more than one row"},
	}
	for _, c := range cases {
		v := archDependencyViolations(c.mods, c.rows)
		if len(v) != 1 || !strings.Contains(v[0], c.want) {
			t.Errorf("%s: got %q, want one violation containing %q", c.name, v, c.want)
		}
	}
}

// TestArchTestOnlyViolations checks that a non-test file may declare a
// TestOnly identifier but use none, not even one it declares itself, and
// that declaring a local name of the same spelling does not hide a use of
// another package's.
//
// Break it by: making archTestOnlyViolations skip every use whose name the
// file declares, as it once did.
func TestArchTestOnlyViolations(t *testing.T) {
	cases := []struct {
		src  string
		want int
	}{
		{"package p\nconst TestOnlyFloor = 1\n", 0},
		{"package p\nfunc TestOnlySet() {}\ntype TestOnlyT int\nvar TestOnlyA, TestOnlyB = 1, 2\n", 0},
		{"package p\nconst TestOnlyFloor = 1\nvar x = TestOnlyFloor\n", 1},
		{"package p\nfunc TestOnlySet() {}\nfunc f() { TestOnlySet() }\n", 1},
		{"package p\nvar x = TestOnlyFloor\n", 1},
		{"package p\nimport \"example.com/seal\"\nvar x = seal.TestOnlyFloor\n", 1},
		{"package p\nimport \"example.com/seal\"\nfunc TestOnlyFloor() {}\nvar x = seal.TestOnlyFloor(8, 1)\n", 1},
		{"package p\n// TestOnlyFloor in a comment is not a use.\nvar s = \"TestOnlyFloor\"\n", 0},
	}
	for _, c := range cases {
		fset := token.NewFileSet()
		f, err := parser.ParseFile(fset, "x.go", c.src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		if v := archTestOnlyViolations(fset, f); len(v) != c.want {
			t.Errorf("%q: got %q, want %d violation(s)", c.src, v, c.want)
		}
	}
}

// TestArchParseRules checks the edges.txt sections, comments and the
// rejection of malformed lines, and the order check on synthetic tables.
//
// Break it by: making archOrderViolations accept an edge whose ends are in
// the wrong order.
func TestArchParseRules(t *testing.T) {
	r, err := archParseRules([]byte("order:\na # top\nb\nedges:\na -> b\nb -> x.example/p\nthird-party:\nx.example/p\n"))
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(r.order, []string{"a", "b"}) || len(r.edges) != 2 || !r.thirdParty["x.example/p"] {
		t.Errorf("parsed %+v", r)
	}
	if v := archOrderViolations(r); len(v) != 0 {
		t.Errorf("a downward table gave %q", v)
	}
	r.edges["b -> a"] = true
	r.edges["a -> y.example/q"] = true
	if v := archOrderViolations(r); len(v) != 2 {
		t.Errorf("an upward edge and an unlisted third-party edge gave %q, want two violations", v)
	}
	for _, bad := range []string{"stray\n", "edges:\na b\n", "order:\na\na\n", "third-party:\nlocal/pkg\n"} {
		if _, err := archParseRules([]byte(bad)); err == nil {
			t.Errorf("archParseRules(%q) gave no error", bad)
		}
	}
}

// archFuzzTargetViolations compares the top-level Fuzz functions of the
// _test.go files with the lines of ci/fuzz-targets.txt, "./<package folder>
// <FuzzName>", both ways (design 11.2: every target is fuzzed on every
// change). Blank lines and lines starting with "#" are skipped.
func archFuzzTargetViolations(files []archFile, list []byte) []string {
	declared := map[string]string{} // "./dir FuzzName" -> file
	for _, f := range files {
		if !f.test {
			continue
		}
		for _, d := range f.ast.Decls {
			if fn, ok := d.(*ast.FuncDecl); ok && fn.Recv == nil && strings.HasPrefix(fn.Name.Name, "Fuzz") && scnIsTestName(fn.Name.Name) {
				declared["./"+f.dir+" "+fn.Name.Name] = f.rel
			}
		}
	}
	var v []string
	listed := map[string]bool{}
	for i, line := range strings.Split(string(list), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		f := strings.Fields(line)
		if len(f) != 2 || !strings.HasPrefix(f[0], "./") {
			v = append(v, fmt.Sprintf("ci/fuzz-targets.txt line %d: want \"./<package folder> <FuzzName>\", got %q", i+1, line))
			continue
		}
		key := f[0] + " " + f[1]
		listed[key] = true
		if _, ok := declared[key]; !ok {
			v = append(v, fmt.Sprintf("ci/fuzz-targets.txt line %d lists %s, which no _test.go file declares", i+1, key))
		}
	}
	for key, rel := range declared {
		if !listed[key] {
			_, name, _ := strings.Cut(key, " ")
			v = append(v, fmt.Sprintf("%s declares fuzz target %s, which ci/fuzz-targets.txt does not list as %q", rel, name, key))
		}
	}
	sort.Strings(v)
	return v
}

// TestArchFuzzTargetsListed fails when a fuzz target in a _test.go file of
// the module is missing from ci/fuzz-targets.txt, so that CI would run only
// its seed corpus, or when the list names a target that does not exist.
//
// Break it by: deleting the "./internal/seal FuzzOpen" line from
// ci/fuzz-targets.txt.
func TestArchFuzzTargetsListed(t *testing.T) {
	root := archRoot(t)
	list, err := os.ReadFile(filepath.Join(root, "ci", "fuzz-targets.txt"))
	if err != nil {
		t.Fatal(err)
	}
	files, _ := archScan(t, root)
	archReport(t, "design 11.2 (every fuzz target in ci/fuzz-targets.txt)", archFuzzTargetViolations(files, list))
}

// TestArchFuzzTargetViolations checks archFuzzTargetViolations on synthetic
// files: an unlisted target, a listed target that does not exist and a
// malformed line are reported; methods, helpers, non-test files and a
// listed target are not.
//
// Break it by: making archFuzzTargetViolations skip the check of listed
// lines against the targets found.
func TestArchFuzzTargetViolations(t *testing.T) {
	parse := func(rel, src string) archFile {
		f, err := parser.ParseFile(token.NewFileSet(), rel, src, parser.SkipObjectResolution)
		if err != nil {
			t.Fatal(err)
		}
		return archFile{rel: rel, dir: path.Dir(rel), test: strings.HasSuffix(rel, "_test.go"), ast: f}
	}
	files := []archFile{
		parse("internal/a/a_test.go", "package a\nfunc FuzzListed(f *testing.F) {}\nfunc FuzzMissing(f *testing.F) {}\nfunc Fuzzy() {}\ntype T int\nfunc (T) FuzzMethod() {}\n"),
		parse("internal/b/b.go", "package b\nfunc FuzzNotATest(f *testing.F) {}\n"),
	}
	list := []byte("# comment\n\n./internal/a FuzzListed\n./internal/a FuzzGone\n./internal/a\n")
	want := []string{
		`ci/fuzz-targets.txt line 4 lists ./internal/a FuzzGone, which no _test.go file declares`,
		`ci/fuzz-targets.txt line 5: want "./<package folder> <FuzzName>", got "./internal/a"`,
		`internal/a/a_test.go declares fuzz target FuzzMissing, which ci/fuzz-targets.txt does not list as "./internal/a FuzzMissing"`,
	}
	if got := archFuzzTargetViolations(files, list); !slices.Equal(got, want) {
		t.Errorf("got:\n  %s\nwant:\n  %s", strings.Join(got, "\n  "), strings.Join(want, "\n  "))
	}
}
