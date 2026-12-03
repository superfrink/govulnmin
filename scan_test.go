package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func loadScan(t *testing.T, path string) *scan {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	s, err := parseScan(f)
	if err != nil {
		t.Fatalf("%s: %v", path, err)
	}
	return s
}

func testBuild() *build {
	return &build{
		path:     "example.com/fx",
		goVer:    "1.21",
		resolved: "go1.25.0",
		modules: map[string]string{
			"example.com/fx":    "",
			"golang.org/x/text": "v0.3.0",
		},
	}
}

func TestNextFixedPicksLowestAboveCurrent(t *testing.T) {
	e := &osvEntry{ID: "x", Affected: []osvAffect{{
		Package: struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		}{Name: "golang.org/x/text", Ecosystem: "Go"},
		Ranges: []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		}{{Type: "SEMVER", Events: []map[string]string{
			{"introduced": "0"}, {"fixed": "0.3.3"},
			{"introduced": "0.4.0"}, {"fixed": "0.5.0"},
		}}},
	}}}

	cur, _ := parseVersion("v0.3.0")
	got, ok := nextFixed(e, "golang.org/x/text", cur)
	if !ok || got.String() != "0.3.3" {
		t.Fatalf("got %v %v, want 0.3.3", got, ok)
	}

	cur, _ = parseVersion("v0.4.5")
	got, ok = nextFixed(e, "golang.org/x/text", cur)
	if !ok || got.String() != "0.5.0" {
		t.Fatalf("got %v %v, want 0.5.0", got, ok)
	}

	// Above every fix range: nothing to do.
	cur, _ = parseVersion("v0.6.0")
	if got, ok := nextFixed(e, "golang.org/x/text", cur); ok {
		t.Fatalf("got %v, want no fix", got)
	}
}

func TestNextFixedToolchainMinorBranch(t *testing.T) {
	// A stdlib advisory with one fix per release branch: the fix for 1.25.x
	// must win over the 1.27.x one.
	s := loadScan(t, "testdata/scan.json")
	e := s.entries["GO-2026-6603"]
	if e == nil {
		t.Fatal("GO-2026-6603 missing from testdata")
	}
	cur, _ := parseVersion("go1.25.0")
	got, ok := nextFixed(e, "stdlib", cur)
	if !ok || got.String() != "1.26.9" {
		t.Fatalf("got %v %v, want 1.26.9", got, ok)
	}
}

func TestBuildPlanMinimalBumps(t *testing.T) {
	s := loadScan(t, "testdata/scan.json")
	p := buildPlan(s, testBuild(), true)

	if p.toolchain == nil {
		t.Fatal("expected a toolchain change")
	}
	if p.toolchain.to != "go1.26.11" {
		t.Errorf("toolchain to = %s, want go1.26.11", p.toolchain.to)
	}
	if len(p.modules) != 1 {
		t.Fatalf("got %d module changes, want 1: %+v", len(p.modules), p.modules)
	}
	m := p.modules[0]
	if m.module != "golang.org/x/text" || m.to != "v0.41.0" || m.from != "v0.3.0" {
		t.Errorf("module change = %+v, want golang.org/x/text v0.3.0 -> v0.41.0", m)
	}
}

func TestBuildPlanDefaultReachable(t *testing.T) {
	// Every finding in the fixture is package-level, so the default (reachable
	// only) leaves nothing to do, while -all plans the bump.
	s := loadScan(t, "testdata/scan.json")
	p := buildPlan(s, testBuild(), false)
	if !p.empty() {
		t.Fatalf("expected an empty plan, got %+v", p)
	}
	if p.skipped != 66 {
		t.Errorf("skipped = %d, want 66", p.skipped)
	}
	if len(buildPlan(s, testBuild(), true).modules) != 1 {
		t.Error("-all did not plan the module bump")
	}
}

func TestBuildPlanModuleOnly(t *testing.T) {
	s := loadScan(t, "testdata/module-only.json")
	p := buildPlan(s, testBuild(), true)
	if p.toolchain != nil {
		t.Errorf("unexpected toolchain change: %+v", p.toolchain)
	}
	if len(p.modules) != 1 || p.modules[0].to != "v0.3.8" {
		t.Fatalf("got %+v", p.modules)
	}
	if !strings.Contains(p.modules[0].osvs[0], "GO-TEST-0001") {
		t.Errorf("osvs = %v", p.modules[0].osvs)
	}
}

// advisory builds one OSV entry with a single affected range for pkg.
func advisory(id, pkg, introduced, fixed string) *osvEntry {
	return &osvEntry{ID: id, Affected: []osvAffect{{
		Package: struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		}{Name: pkg, Ecosystem: "Go"},
		Ranges: []struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		}{{Type: "SEMVER", Events: []map[string]string{
			{"introduced": introduced}, {"fixed": fixed},
		}}},
	}}}
}

// a scan with one called finding against pkg at version ver
func oneFinding(id, pkg, ver string) *scan {
	return &scan{
		entries: map[string]*osvEntry{},
		findings: []finding{{
			OSV:   id,
			Trace: []frame{{Module: pkg, Version: ver, Package: pkg, Function: "F"}},
		}},
	}
}

// A module at v2 already carries its major in the path, so a fix in v3 or
// later cannot be reached by bumping it: go get rejects the version, and the
// import paths would have to change. It has to be reported, not planned.
func TestBuildPlanSkipsMajorThatNeedsANewPath(t *testing.T) {
	for _, mod := range []string{"example.com/dep/v2", "gopkg.in/yaml.v2"} {
		s := oneFinding("GO-TEST-0003", mod, "v2.1.0")
		s.entries["GO-TEST-0003"] = advisory("GO-TEST-0003", mod, "0", "3.0.0")
		b := testBuild()
		b.modules[mod] = "v2.1.0"

		p := buildPlan(s, b, true)
		if len(p.modules) != 0 {
			t.Errorf("%s: planned a version the module path cannot reach: %+v", mod, p.modules)
		}
		if len(p.notes) != 1 || !strings.Contains(p.notes[0], "new module path") {
			t.Errorf("%s: notes = %v, want a new-module-path note", mod, p.notes)
		}
	}
}

// A fix inside the same major on a versioned path is a normal bump.
func TestBuildPlanBumpsWithinVersionedPath(t *testing.T) {
	const mod = "example.com/dep/v2"
	s := oneFinding("GO-TEST-0004", mod, "v2.1.0")
	s.entries["GO-TEST-0004"] = advisory("GO-TEST-0004", mod, "0", "2.4.0")
	b := testBuild()
	b.modules[mod] = "v2.1.0"

	p := buildPlan(s, b, true)
	if len(p.modules) != 1 || p.modules[0].to != "v2.4.0" {
		t.Fatalf("got %+v, want %s v2.1.0 -> v2.4.0", p.modules, mod)
	}
}

// v0 and v1 share the module path, so go get would take the bump, but it is
// still a major version jump and the caller has to decide on it.
func TestBuildPlanLeavesV0ToV1ToTheCaller(t *testing.T) {
	const mod = "example.com/dep"
	s := oneFinding("GO-TEST-0005", mod, "v0.9.0")
	s.entries["GO-TEST-0005"] = advisory("GO-TEST-0005", mod, "0", "1.0.0")
	b := testBuild()
	b.modules[mod] = "v0.9.0"

	p := buildPlan(s, b, true)
	if len(p.modules) != 0 {
		t.Errorf("planned a v0 -> v1 jump: %+v", p.modules)
	}
	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "go get example.com/dep@v1.0.0") {
		t.Errorf("notes = %v, want the version to take", p.notes)
	}
}

// The scanner is compiled in, so the argument list has to carry the directory
// itself: nothing chdirs the caller's process.
func TestScanArgs(t *testing.T) {
	got := scanArgs("/tmp/mod", "", []string{"./..."})
	want := []string{"-json", "-C", "/tmp/mod", "./..."}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("scanArgs = %q, want %q", got, want)
	}

	if got := scanArgs("", "", []string{"./x"}); strings.Join(got, " ") != "-json ./x" {
		t.Errorf("scanArgs with no dir = %q", got)
	}
}

// A named binary is used as given, and a missing one is an error rather than a
// silent fallback: -govulncheck is an override, not a hint.
func TestScanVulnsExternalMissingBinary(t *testing.T) {
	r := &runner{dir: t.TempDir()}
	if _, err := scanVulns(r, "/nonexistent/govulncheck", "", []string{"./..."}); err == nil {
		t.Fatal("expected an error for a missing binary")
	} else if !strings.Contains(err.Error(), "govulncheck") {
		t.Errorf("error = %v, want it to name govulncheck", err)
	}
}

// The built-in scanner is what runs by default, and a module it cannot load
// has to come back as an error, not as a clean scan.
func TestEmbeddedScanFailureIsAnError(t *testing.T) {
	if testing.Short() {
		t.Skip("runs the real scanner")
	}
	r := &runner{dir: t.TempDir()} // no go.mod here
	if _, err := scanVulns(r, "", "", []string{"./..."}); err == nil {
		t.Fatal("expected an error from a directory with no go.mod")
	} else if !strings.Contains(err.Error(), "govulncheck failed") {
		t.Errorf("error = %v, want it to name govulncheck", err)
	}
}

// In text mode govulncheck exits 3 when it finds something, so an external
// scanner doing that is a completed scan, not a crash.
func TestScanVulnsExternalToleratesExitThree(t *testing.T) {
	if testing.Short() {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "scan.json"), []byte(dirtyScan), 0o644); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "govulncheck")
	if err := os.WriteFile(bin, []byte("#!/bin/sh\ncat "+filepath.Join(dir, "scan.json")+"\nexit 3\n"), 0o755); err != nil {
		t.Fatal(err)
	}

	s, err := scanVulns(&runner{dir: dir}, bin, "", []string{"./..."})
	if err != nil {
		t.Fatalf("exit 3 was treated as a failure: %v", err)
	}
	if len(s.findings) != 1 {
		t.Errorf("got %d findings, want 1", len(s.findings))
	}
}

// Any other failure has to be an error, with the scanner's own message: it is
// the only clue about what went wrong.
func TestScanVulnsExternalReportsFailure(t *testing.T) {
	if testing.Short() {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "govulncheck")
	script := "#!/bin/sh\necho 'no go.mod file' >&2\nexit 1\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	_, err := scanVulns(&runner{dir: dir}, bin, "", []string{"./..."})
	if err == nil {
		t.Fatal("expected an error")
	}
	if !strings.Contains(err.Error(), "no go.mod file") {
		t.Errorf("error = %v, want the scanner's own message", err)
	}
}

func TestScanArgsWithLevel(t *testing.T) {
	got := scanArgs("/tmp/mod", "module", []string{"./..."})
	want := []string{"-json", "-scan", "module", "-C", "/tmp/mod"}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("scanArgs(module) = %q, want %q (a module scan takes no patterns)", got, want)
	}
	got = scanArgs("/tmp/mod", "package", []string{"./..."})
	want = []string{"-json", "-scan", "package", "-C", "/tmp/mod", "./..."}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("scanArgs(package) = %q, want %q", got, want)
	}
	if got := scanArgs("", "", []string{"./x"}); strings.Join(got, " ") != "-json ./x" {
		t.Errorf("scanArgs with no dir and no level = %q", got)
	}
}

func TestScanFallback(t *testing.T) {
	noGoFiles := errors.New("govulncheck failed: -: no Go files in /tmp/corpus/x")

	// A package pattern that points at an empty root retries with ./... .
	retry, ok := patternFallback([]string{"."}, noGoFiles)
	if !ok || strings.Join(retry.pkgs, " ") != "./..." {
		t.Errorf("patternFallback(.) = %v %v, want ./...", retry, ok)
	}
	// A module-level scan takes no patterns at all: the retry drops to a
	// package-level scan, which reports no call paths the same way.
	retry, ok = scanFallback("module", []string{"./..."}, noGoFiles)
	if !ok || retry.level != "package" || strings.Join(retry.pkgs, " ") != "./..." {
		t.Errorf("scanFallback(module) = %v %v, want package ./...", retry, ok)
	}
	// Other errors are never retried: a retry would just fail the same way.
	if _, ok := patternFallback([]string{"."}, errors.New("no go.mod file")); ok {
		t.Error("patternFallback retried an unrelated error")
	}
	if _, ok := scanFallback("", []string{"./..."}, noGoFiles); ok {
		t.Error("scanFallback retried a scan that already used ./...")
	}
	if _, ok := scanFallback("package", []string{"./..."}, noGoFiles); ok {
		t.Error("scanFallback retried a package-level scan")
	}
}

// The external retry only helps a wrapper that passes its arguments through,
// so the fake scanner fails until it is handed ./... .
func TestScanVulnsExternalRetriesWithDotSlashDotDotSlash(t *testing.T) {
	if testing.Short() {
		t.Skip("needs /bin/sh")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "govulncheck")
	script := `#!/bin/sh
for a in "$@"; do
  if [ "$a" = "./..." ]; then
    echo '{"finding":{"osv":"GO-TEST"}}'
    exit 0
  fi
done
echo "no Go files in ` + dir + `" >&2
exit 1
`
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}

	s, err := scanVulns(&runner{dir: dir, verbose: true}, bin, "", []string{"."})
	if err != nil {
		t.Fatalf("retry did not happen: %v", err)
	}
	if len(s.findings) != 1 {
		t.Errorf("got %d findings, want 1", len(s.findings))
	}
}

func TestFriendlyScanError(t *testing.T) {
	err := friendlyScanError("go: go.mod requires go >= 1.27.0 (running go 1.26.0; GOTOOLCHAIN=go1.26.0)")
	if !strings.Contains(err.Error(), "requires go >= 1.27.0 but the scanner runs go 1.26.0") ||
		!strings.Contains(err.Error(), "GOTOOLCHAIN=go1.27.0") {
		t.Errorf("friendlyScanError(toolchain) = %v", err)
	}

	err = friendlyScanError("patterns are not accepted for module only scanning")
	if !strings.Contains(err.Error(), "must pass its arguments through") {
		t.Errorf("friendlyScanError(patterns) = %v", err)
	}

	// Anything else keeps the scanner's own words.
	err = friendlyScanError("no go.mod file")
	if !strings.Contains(err.Error(), "govulncheck failed: no go.mod file") {
		t.Errorf("friendlyScanError(other) = %v", err)
	}
}
