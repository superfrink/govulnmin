package main

import (
	"strconv"
	"strings"
	"testing"
	"time"
)

// events builds the range event list for one affected range.
func events(pairs ...string) []map[string]string {
	var out []map[string]string
	for i := 0; i+1 < len(pairs); i += 2 {
		out = append(out, map[string]string{pairs[i]: pairs[i+1]})
	}
	return out
}

// ranged builds one OSV entry for pkg with one affected range per event list.
func ranged(id, pkg string, ranges ...[]map[string]string) *osvEntry {
	a := osvAffect{}
	a.Package.Name = pkg
	a.Package.Ecosystem = "Go"
	for _, ev := range ranges {
		a.Ranges = append(a.Ranges, struct {
			Type   string              `json:"type"`
			Events []map[string]string `json:"events"`
		}{Type: "SEMVER", Events: ev})
	}
	return &osvEntry{ID: id, Affected: []osvAffect{a}}
}

// calledFinding is a finding with a full call path for pkg at ver.
func calledFinding(id, pkg, ver, fn string) finding {
	return finding{
		OSV:   id,
		Trace: []frame{{Module: pkg, Version: ver, Package: pkg, Function: fn}},
	}
}

// One bump per module has to clear every advisory for it, so the plan must
// take the highest of the per-advisory minimums, not the first or the lowest.
func TestBuildPlanTakesHighestFixPerModule(t *testing.T) {
	s := &scan{
		entries: map[string]*osvEntry{},
		findings: []finding{
			calledFinding("GO-TEST-0010", "example.com/dep", "v0.1.0", "A"),
			calledFinding("GO-TEST-0011", "example.com/dep", "v0.1.0", "B"),
		},
	}
	s.entries["GO-TEST-0010"] = advisory("GO-TEST-0010", "example.com/dep", "0", "0.4.0")
	s.entries["GO-TEST-0011"] = advisory("GO-TEST-0011", "example.com/dep", "0", "0.6.0")
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := buildPlan(s, b, true)
	if len(p.modules) != 1 {
		t.Fatalf("got %d module changes, want 1: %+v", len(p.modules), p.modules)
	}
	m := p.modules[0]
	if m.to != "v0.6.0" {
		t.Errorf("to = %s, want v0.6.0 (the higher of the two fixes)", m.to)
	}
	if got := strings.Join(m.osvs, ","); got != "GO-TEST-0010,GO-TEST-0011" {
		t.Errorf("osvs = %s, want both advisories, sorted and without duplicates", got)
	}
	if p.findings != 2 || p.called != 2 {
		t.Errorf("findings/called = %d/%d, want 2/2", p.findings, p.called)
	}
}

// govulncheck reports an advisory once per call path. It is still one
// advisory: it must not be counted, printed or listed twice.
func TestBuildPlanCountsAnAdvisoryOnce(t *testing.T) {
	s := &scan{
		entries: map[string]*osvEntry{},
		findings: []finding{
			calledFinding("GO-TEST-0012", "example.com/dep", "v0.1.0", "A"),
			calledFinding("GO-TEST-0012", "example.com/dep", "v0.1.0", "B"),
		},
	}
	s.entries["GO-TEST-0012"] = advisory("GO-TEST-0012", "example.com/dep", "0", "0.4.0")
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := buildPlan(s, b, true)
	if p.findings != 1 || p.called != 1 {
		t.Errorf("findings/called = %d/%d, want 1/1", p.findings, p.called)
	}
	if len(p.modules) != 1 || len(p.modules[0].osvs) != 1 {
		t.Errorf("got %+v, want one change naming the advisory once", p.modules)
	}
}

// The "N skipped" count is a count of advisories, so the same advisory
// reached by two call paths must still say 1.
func TestBuildPlanSkipsCountDistinctAdvisories(t *testing.T) {
	s := &scan{
		entries: map[string]*osvEntry{},
		findings: []finding{
			{OSV: "GO-TEST-0013", Trace: []frame{{Package: "example.com/dep"}}},
			{OSV: "GO-TEST-0013", Trace: []frame{{Package: "example.com/dep/language"}}},
			{OSV: "GO-TEST-0014", Trace: []frame{{Package: "example.com/dep"}}},
		},
	}
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := buildPlan(s, b, false)
	if p.skipped != 2 {
		t.Errorf("skipped = %d, want 2 distinct advisories", p.skipped)
	}
	if p.findings != 0 || !p.empty() {
		t.Errorf("got findings=%d plan=%+v, want nothing planned", p.findings, p)
	}
	if len(buildPlan(s, b, true).modules) != 0 {
		t.Error("planned a bump for advisories with no fixed version")
	}
}

// The plan is printed, and acted on, in a stable order: a map is not.
func TestBuildPlanOrdersModules(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{}}
	for _, mod := range []string{"z.example/dep", "a.example/dep", "m.example/dep"} {
		s.findings = append(s.findings, calledFinding("GO-"+mod, mod, "v1.0.0", "F"))
		s.entries["GO-"+mod] = advisory("GO-"+mod, mod, "0", "1.0.1")
	}
	b := testBuild()
	b.modules["z.example/dep"] = "v1.0.0"
	b.modules["a.example/dep"] = "v1.0.0"
	b.modules["m.example/dep"] = "v1.0.0"

	p := buildPlan(s, b, true)
	var got []string
	for _, m := range p.modules {
		got = append(got, m.module)
	}
	if want := "a.example/dep,m.example/dep,z.example/dep"; strings.Join(got, ",") != want {
		t.Errorf("order = %v, want %s", got, want)
	}
}

// An advisory whose OSV record is missing from the stream cannot be reasoned
// about, so it is reported rather than silently dropped.
func TestBuildPlanNotesAdvisoryWithNoRecord(t *testing.T) {
	s := &scan{
		entries:  map[string]*osvEntry{},
		findings: []finding{calledFinding("GO-TEST-0015", "example.com/dep", "v0.1.0", "A")},
	}
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := buildPlan(s, b, true)
	if !p.empty() {
		t.Errorf("planned something without an advisory record: %+v", p)
	}
	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "no fixed version applies") {
		t.Errorf("notes = %v, want a no-fixed-version note", p.notes)
	}
}

// Picking which module a finding belongs to decides which line gets bumped.
func TestAffectedModule(t *testing.T) {
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"
	b.modules["stdlib"] = ""

	cases := []struct {
		name    string
		f       finding
		entry   *osvEntry
		mod     string
		version string
	}{
		{
			name:    "stdlib finding names the module in the trace",
			f:       finding{Trace: []frame{{Module: "stdlib", Package: "net/http"}}},
			entry:   ranged("GO-X", "stdlib", events("introduced", "0", "fixed", "1.26.1")),
			mod:     "stdlib",
			version: "go1.25.0",
		},
		{
			name:    "module in the build list uses the build list version",
			f:       finding{Trace: []frame{{Module: "example.com/dep", Version: "v0.0.9"}}},
			entry:   ranged("GO-X", "example.com/dep", events("introduced", "0", "fixed", "0.2.0")),
			mod:     "example.com/dep",
			version: "v0.1.0",
		},
		{
			name:    "module missing from the build list falls back to the trace",
			f:       finding{Trace: []frame{{Module: "example.com/other", Version: "v1.2.3"}}},
			entry:   ranged("GO-X", "example.com/other", events("introduced", "0", "fixed", "1.2.4")),
			mod:     "example.com/other",
			version: "v1.2.3",
		},
		{
			name:    "no trace: the advisory names the standard library",
			f:       finding{},
			entry:   ranged("GO-X", "stdlib", events("introduced", "0", "fixed", "1.26.1")),
			mod:     "stdlib",
			version: "go1.25.0",
		},
		{
			name:    "no trace: the advisory names a module in the build list",
			f:       finding{},
			entry:   ranged("GO-X", "example.com/dep", events("introduced", "0", "fixed", "0.2.0")),
			mod:     "example.com/dep",
			version: "v0.1.0",
		},
		{
			name:    "no trace: the advisory names a module we do not build",
			f:       finding{},
			entry:   ranged("GO-X", "example.com/elsewhere", events("introduced", "0", "fixed", "1.0.1")),
			mod:     "",
			version: "",
		},
	}
	for _, c := range cases {
		mod, version := b.affectedModule(c.f, c.entry)
		if mod != c.mod || version != c.version {
			t.Errorf("%s: got (%q, %q), want (%q, %q)", c.name, mod, version, c.mod, c.version)
		}
	}
}

// where() is what the user sees for a finding that survived a fix, so each
// trace shape has to read sensibly.
func TestFindingWhere(t *testing.T) {
	cases := []struct {
		f    finding
		want string
	}{
		{finding{}, "module level"},
		{finding{Trace: []frame{{Package: "net/http"}}}, "net/http"},
		{finding{Trace: []frame{{Package: "net/http", Function: "Serve"}}}, "net/http.Serve"},
	}
	for _, c := range cases {
		if got := c.f.where(); got != c.want {
			t.Errorf("where() = %q, want %q", got, c.want)
		}
	}
}

// A range that starts above the version in use says nothing about it, and a
// last_affected event ends a range without giving a fix. Reading either as a
// fix would plan a bump that cannot clear the finding.
func TestNextFixedIgnoresInactiveAndOpenRanges(t *testing.T) {
	// The fix range starts after the current version.
	e := ranged("GO-X", "example.com/dep",
		events("introduced", "1.0.0", "fixed", "1.1.0"))
	cur, _ := parseVersion("v0.9.0")
	if got, ok := nextFixed(e, "example.com/dep", cur); ok {
		t.Errorf("got %v, want no fix: the range starts at 1.0.0", got)
	}

	// A range that ends with last_affected has no fix at all.
	e = ranged("GO-X", "example.com/dep",
		events("introduced", "0", "last_affected", "0.5.0"))
	cur, _ = parseVersion("v0.3.0")
	if got, ok := nextFixed(e, "example.com/dep", cur); ok {
		t.Errorf("got %v, want no fix: last_affected gives no version to move to", got)
	}
}

// A later range in the same advisory must not be read for an earlier one.
func TestNextFixedPerReleaseBranch(t *testing.T) {
	e := ranged("GO-X", "example.com/dep",
		events("introduced", "0", "fixed", "0.4.0"),
		events("introduced", "0.5.0", "fixed", "0.6.0"))

	cur, _ := parseVersion("v0.3.0")
	if got, ok := nextFixed(e, "example.com/dep", cur); !ok || got.String() != "0.4.0" {
		t.Errorf("got %v %v, want 0.4.0", got, ok)
	}
	cur, _ = parseVersion("v0.5.2")
	if got, ok := nextFixed(e, "example.com/dep", cur); !ok || got.String() != "0.6.0" {
		t.Errorf("got %v %v, want 0.6.0", got, ok)
	}
}

// Advisory ranges name other modules too; only ours may be read.
func TestNextFixedIgnoresOtherPackages(t *testing.T) {
	e := &osvEntry{ID: "GO-X", Affected: []osvAffect{
		{Package: struct {
			Name      string `json:"name"`
			Ecosystem string `json:"ecosystem"`
		}{Name: "example.com/other"}},
	}}
	e.Affected[0].Ranges = []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	}{{Type: "SEMVER", Events: events("introduced", "0", "fixed", "9.9.9")}}

	cur, _ := parseVersion("v0.1.0")
	if got, ok := nextFixed(e, "example.com/dep", cur); ok {
		t.Errorf("got %v from another module's range", got)
	}
}

func TestDescribeReplace(t *testing.T) {
	cases := []struct{ path, version, dir, want string }{
		{"example.com/upstream", "v1.2.3", "", "example.com/upstream v1.2.3"},
		{"", "", "/src/dep", "a local directory /src/dep"},
		{"example.com/upstream", "", "", "example.com/upstream"},
		{"", "", "", "another version"},
	}
	for _, c := range cases {
		if got := describeReplace(c.path, c.version, c.dir); got != c.want {
			t.Errorf("describeReplace(%q, %q, %q) = %q, want %q", c.path, c.version, c.dir, got, c.want)
		}
	}
}

// toolchainVersion is the version stdlib advisories are compared against, so
// each of the three sources has to be read in the right order.
func TestToolchainVersionFallbacks(t *testing.T) {
	cases := []struct {
		b    build
		want string
	}{
		{build{goVer: "1.22", toolVer: "go1.24.1", resolved: "go1.25.0"}, "go1.25.0"},
		{build{goVer: "1.22", toolVer: "go1.24.1"}, "go1.24.1"},
		{build{goVer: "1.22"}, "go1.22"},
	}
	for _, c := range cases {
		if got := c.b.toolchainVersion(); got != c.want {
			t.Errorf("toolchainVersion(%+v) = %q, want %q", c.b, got, c.want)
		}
	}
}

// A scanner version arrives without the "v" as often as with it; the printed
// name should always look the same, and the toolchain may only arrive in the
// SBOM.
func TestParseScanFallbacks(t *testing.T) {
	s, err := parseScan(strings.NewReader(
		`{"config":{"scanner_name":"govulncheck","scanner_version":"1.8.0"}}` + "\n" +
			`{"SBOM":{"go_version":"go1.25.0"}}` + "\n" +
			`{"progress":{"message":"ignored"}}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.scanner != "govulncheck@v1.8.0" {
		t.Errorf("scanner = %q, want govulncheck@v1.8.0", s.scanner)
	}
	if s.toolchain != "go1.25.0" {
		t.Errorf("toolchain = %q, want go1.25.0 from the SBOM", s.toolchain)
	}

	// The config wins over the SBOM when both are present.
	s, err = parseScan(strings.NewReader(
		`{"SBOM":{"go_version":"go1.24.0"}}` + "\n" +
			`{"config":{"scanner_name":"govulncheck","scanner_version":"v1.8.0","go_version":"go1.25.0"}}` + "\n"))
	if err != nil {
		t.Fatal(err)
	}
	if s.toolchain != "go1.25.0" {
		t.Errorf("toolchain = %q, want the config's go1.25.0", s.toolchain)
	}

	// An empty stream is an empty scan, not an error.
	s, err = parseScan(strings.NewReader(""))
	if err != nil || s.scanner != "" || len(s.findings) != 0 {
		t.Errorf("empty stream = %+v, %v", s, err)
	}

	// Truncated or malformed output is an error: a half-read stream is not a
	// clean result.
	if _, err := parseScan(strings.NewReader(`{"config":`)); err == nil {
		t.Error("expected an error for truncated JSON")
	}
}

// "No fix exists for Go 1.25" is the line that explains an unavoidable minor
// version jump, so printPlan has to produce it only when the minor changes.
func TestPrintPlanExplainsToolchainJump(t *testing.T) {
	var c capture
	c.start(t)
	printPlan(&plan{toolchain: &toolchainChange{
		from: "go1.25.0", to: "go1.26.9", osvs: []string{"GO-2026-0001"},
	}})
	out := c.out.String()
	if !strings.Contains(out, "no fix exists for Go 1.25") {
		t.Errorf("no explanation of the minor jump:\n%s", out)
	}
	if !strings.Contains(out, "go1.25.0 -> go1.26.9") {
		t.Errorf("no toolchain line:\n%s", out)
	}

	c = capture{}
	c.start(t)
	printPlan(&plan{toolchain: &toolchainChange{
		from: "go1.26.1", to: "go1.26.9", osvs: []string{"GO-2026-0001"},
	}})
	if strings.Contains(c.out.String(), "no fix exists for Go") {
		t.Errorf("claimed a minor jump for a patch bump:\n%s", c.out.String())
	}
}

// A long advisory list is trimmed so the module column stays readable.
func TestOSVListTruncatesLongLists(t *testing.T) {
	if got := osvList([]string{"A", "B", "C"}); got != "(A, B, C)" {
		t.Errorf("osvList of three = %q", got)
	}
	got := osvList([]string{"A", "B", "C", "D", "E"})
	if got != "(A, B, C and 2 more)" {
		t.Errorf("osvList of five = %q, want (A, B, C and 2 more)", got)
	}
}

// A module can be in the findings without being in the build list, when the
// require lines stand in for a failed go list -m all. The plan then has no
// build version to show, so it uses the one the finding was against and says
// that go get will add the module.
func TestPlanModuleMissingFromBuildList(t *testing.T) {
	s := oneFinding("GO-TEST-0020", "example.com/gone", "v0.2.0")
	s.entries["GO-TEST-0020"] = advisory("GO-TEST-0020", "example.com/gone", "0", "0.5.0")
	b := testBuild() // does not list example.com/gone

	p := buildPlan(s, b, true)
	if len(p.modules) != 1 {
		t.Fatalf("got %d module changes, want 1: %+v", len(p.modules), p.modules)
	}
	if m := p.modules[0]; m.from != "v0.2.0" || m.to != "v0.5.0" {
		t.Errorf("change = %s -> %s, want v0.2.0 -> v0.5.0", m.from, m.to)
	}
	var found bool
	for _, n := range p.notes {
		if strings.Contains(n, "not in the build list") && strings.Contains(n, "v0.5.0") {
			found = true
		}
	}
	if !found {
		t.Errorf("no note about the missing build entry: %q", p.notes)
	}
}

// printPlan never leaves the from column blank, even for a hand-built plan
// that has no version to show.
func TestPrintPlanWithoutFromVersion(t *testing.T) {
	var c capture
	c.start(t)
	printPlan(&plan{modules: []modChange{{module: "example.com/x", to: "v1.2.3", osvs: []string{"GO-TEST-0030"}}}})
	if got := c.out.String(); !strings.Contains(got, "example.com/x  (unknown) -> v1.2.3") {
		t.Errorf("got %q, want an (unknown) from column", got)
	}
}

func TestPlanChanges(t *testing.T) {
	if n := (&plan{}).changes(); n != 0 {
		t.Errorf("empty plan = %d changes, want 0", n)
	}
	p := &plan{
		toolchain: &toolchainChange{from: "go1.25.0", to: "go1.26.9"},
		modules:   []modChange{{module: "a"}, {module: "b"}},
	}
	if n := p.changes(); n != 3 {
		t.Errorf("changes = %d, want 3 (one toolchain edit, one go get)", n)
	}
}

func TestFirstLinesTruncates(t *testing.T) {
	var lines []string
	for i := 1; i <= 25; i++ {
		lines = append(lines, "line "+strconv.Itoa(i))
	}
	got := strings.Split(firstLines(strings.Join(lines, "\n"), 20), "\n")
	if len(got) != 21 || got[20] != "..." {
		t.Errorf("got %d lines ending %q, want 20 lines and an ellipsis", len(got), got[len(got)-1])
	}
	if short := firstLines("a\nb", 20); short != "a\nb" {
		t.Errorf("short output changed: %q", short)
	}
}

func TestHasEnv(t *testing.T) {
	env := []string{"PATH=/bin", "GOVERSION=go1.26.0"}
	if !hasEnv(env, "GOVERSION") {
		t.Error("GOVERSION not found")
	}
	if hasEnv(env, "VERSION") || hasEnv(env, "GOVERSIO") {
		t.Error("matched a key it should not")
	}
	if hasEnv(nil, "GOVERSION") {
		t.Error("found a key in an empty environment")
	}
}

// Pre-release identifiers sort numerically when they are numbers and
// lexically when they are not, and a shorter list sorts first. Getting this
// backwards would read a beta as newer than the release that fixed something.
func TestComparePreOrdering(t *testing.T) {
	order := []string{
		"v1.0.0-alpha",
		"v1.0.0-alpha.1",
		"v1.0.0-alpha.2",
		"v1.0.0-alpha.10",
		"v1.0.0-beta",
		"v1.0.0-rc.1",
		"v1.0.0",
	}
	for i := 1; i < len(order); i++ {
		a, okA := parseVersion(order[i-1])
		b, okB := parseVersion(order[i])
		if !okA || !okB {
			t.Fatalf("could not parse %q or %q", order[i-1], order[i])
		}
		if c := compareVersion(a, b); c >= 0 {
			t.Errorf("%s should sort before %s", order[i-1], order[i])
		}
	}
}

// The main module is invisible to govulncheck's findings, so advisories that
// affect this very module must surface as notes instead of being dropped.
func TestMainModuleAdvisoriesBecomeNotes(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{
		"GO-2026-0001": ranged("GO-2026-0001", "example.com/m", []map[string]string{{"introduced": "0", "fixed": "1.2.3"}}),
		"GO-2026-0002": ranged("GO-2026-0002", "example.com/other", []map[string]string{{"introduced": "0", "fixed": "1.0.0"}}),
	}}
	b := &build{path: "example.com/m", modules: map[string]string{}, replaced: map[string]string{}}
	p := buildPlan(s, b, true)
	joined := strings.Join(p.notes, "\n")
	if !strings.Contains(joined, "GO-2026-0001: the main module itself is affected") {
		t.Fatalf("expected a main-module note for GO-2026-0001, got notes:\n%s", joined)
	}
	if strings.Contains(joined, "GO-2026-0002: the main module") {
		t.Fatalf("an advisory about another module must not be a main-module note:\n%s", joined)
	}
	if strings.Contains(joined, "example.com/m: no fixed version") {
		t.Fatalf("the main-module advisory must not fall through to the no-fix note:\n%s", joined)
	}
}

func TestMainModuleAdvisoriesAreSortedAndNoneIsEmpty(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{
		"GO-2026-0009": ranged("GO-2026-0009", "example.com/m", []map[string]string{{"introduced": "0", "fixed": "2.0.0"}}),
		"GO-2026-0001": ranged("GO-2026-0001", "example.com/m", []map[string]string{{"introduced": "1.0.0"}}),
		"GO-2026-0005": ranged("GO-2026-0005", "example.com/m", []map[string]string{{"introduced": "0", "last_affected": "1.5.0"}}),
	}}
	b := &build{path: "example.com/m", modules: map[string]string{}, replaced: map[string]string{}}
	got := mainModuleAdvisories(s, b)
	want := []string{
		"GO-2026-0001: the main module itself is affected by this advisory; a dependency bump cannot fix it, release a new version of example.com/m instead",
		"GO-2026-0005: the main module itself is affected by this advisory; a dependency bump cannot fix it, release a new version of example.com/m instead",
		"GO-2026-0009: the main module itself is affected by this advisory; a dependency bump cannot fix it, release a new version of example.com/m instead",
	}
	if len(got) != len(want) {
		t.Fatalf("got %d notes, want %d: %v", len(got), len(want), got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Errorf("note %d:\n got %q\nwant %q", i, got[i], want[i])
		}
	}
}

func TestMainModuleAdvisoriesSkippedWithoutModulePath(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{
		"GO-2026-0001": ranged("GO-2026-0001", "example.com/m", []map[string]string{{"introduced": "0", "fixed": "1.2.3"}}),
	}}
	b := &build{modules: map[string]string{}, replaced: map[string]string{}}
	if got := mainModuleAdvisories(s, b); got != nil {
		t.Fatalf("no main module path, expected no notes, got %v", got)
	}
}

// publishedEntry is an advisory like advisory(), with a published date set
// relative to a fixed "now" so grace-period tests are deterministic.
var graceNow = time.Date(2026, 12, 2, 12, 0, 0, 0, time.UTC)

func publishedEntry(id, pkg string, daysAgo float64) *osvEntry {
	fixed := "0.4.0"
	if pkg == "stdlib" {
		// A fix above the test build's go1.25.0 toolchain.
		fixed = "1.25.9"
	}
	e := advisory(id, pkg, "0", fixed)
	e.Published = graceNow.Add(time.Duration(-daysAgo * float64(24*time.Hour)))
	return e
}

func graceScan(id, pkg string, daysAgo float64) (*scan, *osvEntry) {
	e := publishedEntry(id, pkg, daysAgo)
	s := &scan{
		entries:  map[string]*osvEntry{id: e},
		findings: []finding{calledFinding(id, pkg, "v0.1.0", "A")},
	}
	return s, e
}

func graceOpts(grace time.Duration, ignore ...string) planOpts {
	m := map[string]bool{}
	for _, i := range ignore {
		m[i] = true
	}
	return planOpts{all: true, grace: grace, ignoreModules: m, clock: func() time.Time { return graceNow }}
}

// An advisory published within the grace period is reported but not fixed.
func TestGracePeriodDefersYoungAdvisory(t *testing.T) {
	s, _ := graceScan("GO-TEST-0030", "example.com/dep", 2)
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if len(p.modules) != 0 {
		t.Errorf("got %d module changes, want 0: %+v", len(p.modules), p.modules)
	}
	// The advisory stays reported: grace is a courtesy, not a hole.
	if p.findings != 1 {
		t.Errorf("findings = %d, want 1", p.findings)
	}
	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "grace period") {
		t.Errorf("notes = %v, want one grace-period note", p.notes)
	}
}

// An advisory published exactly grace days ago is out of the window: the
// window is [published, published+grace).
func TestGracePeriodBoundaryIsOutOfGrace(t *testing.T) {
	s, _ := graceScan("GO-TEST-0031", "example.com/dep", 7)
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if len(p.modules) != 1 || p.modules[0].to != "v0.4.0" {
		t.Errorf("plan = %+v, want the bump at exactly the boundary", p.modules)
	}
	if len(p.notes) != 0 {
		t.Errorf("notes = %v, want none", p.notes)
	}
}

// An advisory older than the grace period is fixed as usual.
func TestGracePeriodAgedAdvisoryStillBumped(t *testing.T) {
	s, _ := graceScan("GO-TEST-0032", "example.com/dep", 10)
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if len(p.modules) != 1 || p.modules[0].to != "v0.4.0" {
		t.Errorf("plan = %+v, want the bump", p.modules)
	}
}

// A young standard library advisory defers the toolchain bump too.
func TestGracePeriodSkipsToolchain(t *testing.T) {
	s, _ := graceScan("GO-TEST-0033", "stdlib", 1)
	b := testBuild()
	b.toolchainVersion()

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if p.toolchain != nil {
		t.Errorf("toolchain change = %+v, want none", p.toolchain)
	}
	if p.findings != 1 || len(p.notes) != 1 {
		t.Errorf("findings = %d, notes = %v, want 1 and one grace note", p.findings, p.notes)
	}
}

// An advisory with no published date is never deferred: absent data must not
// silently suppress a fix.
func TestGracePeriodNeedsAPublishedDate(t *testing.T) {
	s, e := graceScan("GO-TEST-0034", "example.com/dep", 2)
	e.Published = time.Time{}
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if len(p.modules) != 1 {
		t.Errorf("plan = %+v, want the bump despite the missing date", p.modules)
	}
}

// A listed module is left at its current version, with a note saying what the
// fix would have been.
func TestIgnoreModulesSkipsBump(t *testing.T) {
	s, _ := graceScan("GO-TEST-0035", "example.com/dep", 30)
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(0, "example.com/dep"))
	if len(p.modules) != 0 {
		t.Errorf("got module changes %+v, want none", p.modules)
	}
	if p.findings != 1 {
		t.Errorf("findings = %d, want 1: the advisory is still reported", p.findings)
	}
	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "ignored by -ignore-modules") ||
		!strings.Contains(p.notes[0], "v0.4.0") {
		t.Errorf("notes = %v, want one ignore note naming the skipped fix", p.notes)
	}
}

// Only the listed modules are ignored; the rest are fixed as usual.
func TestIgnoreModulesLeavesOthersAlone(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{}}
	s.entries["GO-TEST-0036"] = advisory("GO-TEST-0036", "example.com/dep", "0", "0.4.0")
	s.entries["GO-TEST-0037"] = advisory("GO-TEST-0037", "example.com/other", "0", "1.2.0")
	s.findings = []finding{
		calledFinding("GO-TEST-0036", "example.com/dep", "v0.1.0", "A"),
		calledFinding("GO-TEST-0037", "example.com/other", "v1.0.0", "B"),
	}
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"
	b.modules["example.com/other"] = "v1.0.0"

	p := planFixes(s, b, graceOpts(0, "example.com/dep"))
	if len(p.modules) != 1 || p.modules[0].module != "example.com/other" {
		t.Errorf("modules = %+v, want only example.com/other", p.modules)
	}
}

// "stdlib" in the ignore list skips the toolchain bump.
func TestIgnoreModulesSkipsToolchain(t *testing.T) {
	s, _ := graceScan("GO-TEST-0038", "stdlib", 30)
	b := testBuild()

	p := planFixes(s, b, graceOpts(0, "stdlib"))
	if p.toolchain != nil {
		t.Errorf("toolchain change = %+v, want none", p.toolchain)
	}
	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "ignored by -ignore-modules") {
		t.Errorf("notes = %v, want one ignore note", p.notes)
	}
}

// The grace note appears once per advisory even when govulncheck reports the
// advisory through several call paths.
func TestGracePeriodNoteAppearsOncePerAdvisory(t *testing.T) {
	s := &scan{entries: map[string]*osvEntry{}}
	e := publishedEntry("GO-TEST-0039", "example.com/dep", 2)
	s.entries["GO-TEST-0039"] = e
	s.findings = []finding{
		calledFinding("GO-TEST-0039", "example.com/dep", "v0.1.0", "A"),
		calledFinding("GO-TEST-0039", "example.com/dep", "v0.1.0", "B"),
	}
	b := testBuild()
	b.modules["example.com/dep"] = "v0.1.0"

	p := planFixes(s, b, graceOpts(7*24*time.Hour))
	if len(p.notes) != 1 {
		t.Errorf("notes = %v, want exactly one", p.notes)
	}
}

// The "no change made" message names the new flags when they exclude every
// fix the scan found.
func TestExcludedFlagsNamesTheNewFlags(t *testing.T) {
	cases := []struct {
		o    options
		want string
	}{
		{options{}, ""},
		{options{noModules: true}, "-no-modules"},
		{options{noModules: true, noToolchain: true}, "-no-modules and -no-toolchain"},
		{options{grace: 7 * 24 * time.Hour}, "-grace-days"},
		{options{ignoreModules: map[string]bool{"example.com/dep": true}}, "-ignore-modules"},
		{options{noModules: true, grace: 24 * time.Hour, ignoreModules: map[string]bool{"m": true}},
			"-no-modules and -grace-days and -ignore-modules"},
	}
	for _, c := range cases {
		if got := excludedFlags(c.o); got != c.want {
			t.Errorf("excludedFlags(%+v) = %q, want %q", c.o, got, c.want)
		}
	}
}
