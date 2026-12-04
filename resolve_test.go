package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// metaMap is a metaFunc backed by a table, so the resolving logic can be
// tested without go, a proxy or a network.
func metaMap(t *testing.T, table map[string]moduleMeta) metaFunc {
	t.Helper()
	return func(module, ver string) (moduleMeta, error) {
		if m, ok := table[module+"@"+ver]; ok {
			return m, nil
		}
		return moduleMeta{}, nil // a module with no requirements of its own
	}
}

// requires builds a moduleMeta that requires the given module@version pairs.
func requires(pairs ...string) moduleMeta {
	m := moduleMeta{}
	for i := 0; i+1 < len(pairs); i += 2 {
		m.requires = append(m.requires, requirement{module: pairs[i], version: pairs[i+1]})
	}
	return m
}

func planWith(changes ...modChange) *plan {
	return &plan{modules: changes}
}

// The reported bug: x/net at v0.62.0 requires x/sys v0.49.0, while x/sys's own
// advisory minimum is v0.44.0. One go get naming both at the planned versions
// is refused outright, so the plan has to carry the higher version and say why
// it is higher than the advisory asked for.
func TestResolveRaisesVersionRequiredByAnotherPlannedModule(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0", osvs: []string{"GO-TEST-4918"}},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0", osvs: []string{"GO-TEST-5024"}},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0": requires("golang.org/x/sys", "v0.49.0"),
	})

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.49.0" {
		t.Errorf("x/sys to = %s, want v0.49.0 (forced by x/net v0.62.0)", got)
	}
	if got := p.modules[1].minTo; got != "v0.44.0" {
		t.Errorf("minTo = %q, want the advisory minimum v0.44.0 kept for the note", got)
	}
	if got := strings.Join(p.modules[1].raisedBy, ","); got != "golang.org/x/net v0.62.0" {
		t.Errorf("raisedBy = %q, want the module that forced the raise", got)
	}
	if got := p.modules[0].to; got != "v0.62.0" {
		t.Errorf("x/net to = %s, want it untouched", got)
	}
	if len(p.modules[0].raisedBy) != 0 || p.modules[0].minTo != "" {
		t.Errorf("x/net was marked as raised: %+v", p.modules[0])
	}
}

// A plan whose versions already agree needs no change and no note.
func TestResolveLeavesACoherentPlanAlone(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.49.0"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		// A requirement at or below the planned version changes nothing.
		"golang.org/x/net@v0.62.0": requires("golang.org/x/sys", "v0.49.0"),
	})

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.49.0" {
		t.Errorf("x/sys to = %s, want it unchanged", got)
	}
	if len(p.notes) != 0 {
		t.Errorf("notes = %v, want none", p.notes)
	}
}

// A lower requirement must never pull a planned version back down: the plan is
// the maximum of the advisory minimum and what the graph needs.
func TestResolveDoesNotLowerAPlannedVersion(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.49.0"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0": requires("golang.org/x/sys", "v0.40.0"),
	})

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.49.0" {
		t.Errorf("x/sys to = %s, want the advisory minimum v0.49.0 kept", got)
	}
	if p.modules[1].minTo != "" {
		t.Errorf("minTo = %q, want empty for a version that was never raised", p.modules[1].minTo)
	}
}

// Raising one module can expose a new requirement from the raised version, so
// resolving has to iterate to a fixpoint rather than sweep once.
func TestResolveChainsAcrossRounds(t *testing.T) {
	// Deliberately ordered so the raiser is last: nothing is discovered in the
	// first pass over text and sys, only in the second.
	p := planWith(
		modChange{module: "golang.org/x/text", from: "v0.32.0", to: "v0.41.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.40.0"},
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0":  requires("golang.org/x/sys", "v0.49.0"),
		"golang.org/x/sys@v0.49.0":  requires("golang.org/x/text", "v0.45.0"),
		"golang.org/x/sys@v0.40.0":  requires("golang.org/x/text", "v0.33.0"),
		"golang.org/x/text@v0.41.0": {},
		"golang.org/x/text@v0.45.0": {},
	})

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.49.0" {
		t.Errorf("x/sys to = %s, want v0.49.0", got)
	}
	if got := p.modules[0].to; got != "v0.45.0" {
		t.Errorf("x/text to = %s, want v0.45.0 from the raised x/sys's own go.mod", got)
	}
	if got := p.modules[0].minTo; got != "v0.41.0" {
		t.Errorf("x/text minTo = %q, want the advisory minimum v0.41.0", got)
	}
	if got := strings.Join(p.modules[0].raisedBy, ","); got != "golang.org/x/sys v0.49.0" {
		t.Errorf("x/text raisedBy = %q, want the raised x/sys", got)
	}
}

// A module outside the plan is not pinned by go get, so its version is MVS's
// business, not the plan's: only planned modules can conflict with each other.
func TestResolveIgnoresRequirementsForUnplannedModules(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0": requires(
			"golang.org/x/term", "v0.47.0",
			"golang.org/x/sys", "v0.44.0",
		),
	})

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.44.0" {
		t.Errorf("x/sys to = %s, want it unchanged", got)
	}
	if len(p.notes) != 0 {
		t.Errorf("notes = %v, want none", p.notes)
	}
}

// When several planned versions force the same module up, the note names all
// of them, in a stable order, and only once.
func TestResolveRecordsEveryModuleThatForcedTheRaise(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"},
		modChange{module: "google.golang.org/grpc", from: "v1.79.1", to: "v1.83.1"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0":       requires("golang.org/x/sys", "v0.49.0"),
		"google.golang.org/grpc@v1.83.1": requires("golang.org/x/sys", "v0.50.0"),
	})

	resolveVersions(p, meta, "1.22")
	// Run again: a second pass must not duplicate the note entries.
	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.50.0" {
		t.Errorf("x/sys to = %s, want the highest forced version v0.50.0", got)
	}
	want := "golang.org/x/net v0.62.0,google.golang.org/grpc v1.83.1"
	if got := strings.Join(p.modules[1].raisedBy, ","); got != want {
		t.Errorf("raisedBy = %q, want %q", got, want)
	}
}

// Reading a planned version's go.mod needs the module cache, which can be
// empty offline. A conflict is still reported by go get, so an unreadable
// go.mod is a note, not an error, and never one per round.
func TestResolveNotesUnreadableGoMod(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"},
	)
	meta := func(module, ver string) (moduleMeta, error) {
		return moduleMeta{}, fmt.Errorf("module lookup disabled by GOPROXY=off")
	}

	resolveVersions(p, meta, "1.22")

	if got := p.modules[1].to; got != "v0.44.0" {
		t.Errorf("x/sys to = %s, want the plan left as it was", got)
	}
	// One note per module whose go.mod could not be read, and running again
	// must not add a second note per module.
	resolveVersions(p, meta, "1.22")
	if len(p.notes) != 2 {
		t.Fatalf("notes = %v, want one per planned module", p.notes)
	}
	for _, want := range []string{"golang.org/x/net v0.62.0", "golang.org/x/sys v0.44.0", "GOPROXY=off"} {
		if !strings.Contains(strings.Join(p.notes, "\n"), want) {
			t.Errorf("notes = %v, want them to name %q", p.notes, want)
		}
	}
}

// A fix version can carry a go directive above this module's. go get raises
// the go directive to take it, which is fine unless GOTOOLCHAIN pins an older
// toolchain — so it is worth a note even though the plan itself does not
// change.
func TestResolveNotesGoDirectiveAboveThisModule(t *testing.T) {
	p := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"},
	)
	meta := metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0": {goVer: "1.26.0"},
	})

	resolveVersions(p, meta, "1.22")

	if len(p.notes) != 1 || !strings.Contains(p.notes[0], "needs go >= 1.26.0") {
		t.Fatalf("notes = %v, want a go-directive note", p.notes)
	}
	if !strings.Contains(p.notes[0], "go 1.22") {
		t.Errorf("note does not say what this module has:\n%s", p.notes[0])
	}
	// A go directive at or below this module's is not news.
	p2 := planWith(
		modChange{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0"},
		modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"},
	)
	resolveVersions(p2, metaMap(t, map[string]moduleMeta{
		"golang.org/x/net@v0.62.0": {goVer: "1.22.0"},
	}), "1.22")
	if len(p2.notes) != 0 {
		t.Errorf("notes = %v, want none for a go directive this module already meets", p2.notes)
	}
}

// A plan with one module change cannot conflict with itself, and a dry run of
// such a plan must not need the network to print.
func TestResolveSkipsASingleModulePlan(t *testing.T) {
	p := planWith(modChange{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.44.0"})
	called := false
	meta := func(module, ver string) (moduleMeta, error) {
		called = true
		return moduleMeta{}, nil
	}

	resolveVersions(p, meta, "1.22")

	if called {
		t.Error("read a go.mod for a plan that cannot conflict")
	}
	if got := p.modules[0].to; got != "v0.44.0" {
		t.Errorf("to = %s, want it unchanged", got)
	}
}

// A version raised above the advisory minimum has to be visible in the plan,
// or the tool silently stops being minimal: a reader cannot tell a forced jump
// from a sloppy one.
func TestPrintPlanShowsRaisedVersion(t *testing.T) {
	var c capture
	c.start(t)
	printPlan(&plan{modules: []modChange{
		{module: "golang.org/x/net", from: "v0.48.0", to: "v0.62.0", osvs: []string{"GO-2026-4918"}},
		{module: "golang.org/x/sys", from: "v0.39.0", to: "v0.49.0", osvs: []string{"GO-2026-5024"},
			minTo: "v0.44.0", raisedBy: []string{"golang.org/x/net v0.62.0"}},
	}})
	out := c.out.String()
	if !strings.Contains(out, "golang.org/x/sys  v0.39.0 -> v0.49.0") {
		t.Errorf("no x/sys line at the raised version:\n%s", out)
	}
	if !strings.Contains(out, "raised from v0.44.0: required by golang.org/x/net v0.62.0") {
		t.Errorf("no explanation of the raise:\n%s", out)
	}
	// A module that was not raised stays a one-line entry, so the raise is
	// explained exactly once.
	if n := strings.Count(out, "raised from"); n != 1 {
		t.Errorf("%d raise annotations, want 1:\n%s", n, out)
	}
}

// The same line has to work when the module is absent from the build list, in
// which case printPlan has no from version to show.
func TestPrintPlanShowsRaisedVersionWithoutFrom(t *testing.T) {
	var c capture
	c.start(t)
	printPlan(&plan{modules: []modChange{
		{module: "example.com/gone", to: "v0.5.0", minTo: "v0.3.0", raisedBy: []string{"example.com/dep v1.2.0"}},
	}})
	out := c.out.String()
	if !strings.Contains(out, "(unknown) -> v0.5.0") {
		t.Errorf("no unknown-from line:\n%s", out)
	}
	if !strings.Contains(out, "raised from v0.3.0") {
		t.Errorf("no raise note:\n%s", out)
	}
}

const netSource = "package net\n\nimport \"example.com/sys\"\n\nfunc Do() int { return sys.Level() }\n"

// conflictModule writes a module that needs example.com/net and
// example.com/sys, and a proxy in which the fixed net release requires a
// higher sys than the advisory's own minimum: example.com/net v0.2.0 requires
// example.com/sys v0.3.0, while the sys advisory is fixed at v0.2.0.
func conflictModule(t *testing.T) (dir, proxy string) {
	t.Helper()
	dir, proxy = t.TempDir(), t.TempDir()
	for _, v := range []string{"v0.1.0", "v0.2.0", "v0.3.0"} {
		proxyModule(t, proxy, "example.com/sys", v,
			"package sys\n\nfunc Level() int { return 1 }\n")
	}
	proxyModuleMod(t, proxy, "example.com/net", "v0.1.0",
		"module example.com/net\n\ngo 1.22\n\nrequire example.com/sys v0.1.0\n", netSource)
	proxyModuleMod(t, proxy, "example.com/net", "v0.2.0",
		"module example.com/net\n\ngo 1.22\n\nrequire example.com/sys v0.3.0\n", netSource)

	writeFile := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("go.mod", "module example.com/fx\n\ngo 1.22\n\nrequire (\n"+
		"\texample.com/net v0.1.0\n\texample.com/sys v0.1.0\n)\n")
	writeFile("fx.go", "package fx\n\nimport \"example.com/net\"\n\nfunc Use() int { return net.Do() }\n")

	t.Setenv("GOPROXY", "file://"+proxy)
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GONOSUMDB", "")
	return dir, proxy
}

const conflictScan = `{"config":{"scanner_name":"govulncheck","scanner_version":"v1.8.0","go_version":"go1.25.0"}}
{"osv":{"id":"GO-TEST-3001","summary":"net is vulnerable","affected":[{"package":{"name":"example.com/net","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.0"}]}]}]}}
{"osv":{"id":"GO-TEST-3002","summary":"sys is vulnerable","affected":[{"package":{"name":"example.com/sys","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.0"}]}]}]}}
{"finding":{"osv":"GO-TEST-3001","trace":[{"module":"example.com/net","version":"v0.1.0","package":"example.com/net","function":"Do"}]}}
{"finding":{"osv":"GO-TEST-3002","trace":[{"module":"example.com/sys","version":"v0.1.0","package":"example.com/sys","function":"Level"}]}}
`

// The end of the reported bug, end to end: two modules planned at their own
// minimums would make go get refuse the whole set and change nothing. The
// resolved plan is applied in one go get, and the build, the tests and the
// rescan still verify it.
func TestFixResolvesVersionConflictAndApplies(t *testing.T) {
	dir, _ := conflictModule(t)
	fake := fakeScanner(t, dir, conflictScan, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	out := c.out.String()
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstdout: %s\nstderr: %s", code, out, c.err.String())
	}
	if !strings.Contains(out, "example.com/sys  v0.1.0 -> v0.3.0") {
		t.Errorf("the plan does not carry the forced sys version:\n%s", out)
	}
	if !strings.Contains(out, "raised from v0.2.0: required by example.com/net v0.2.0") {
		t.Errorf("the raise is not explained:\n%s", out)
	}
	if strings.Contains(out, "not example.com/sys@") {
		t.Errorf("go get rejected the set:\n%s", out)
	}

	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	got := string(gomod)
	if !strings.Contains(got, "example.com/net v0.2.0") {
		t.Errorf("net was not bumped:\n%s", got)
	}
	if !strings.Contains(got, "example.com/sys v0.3.0") {
		t.Errorf("sys was not raised to the required version:\n%s", got)
	}
	if !strings.Contains(out, "clean: 0 advisories") {
		t.Errorf("no clean rescan:\n%s", out)
	}
}

// A dry run has to show the same plan a real run would apply, because the
// point of -n is to be a check that predicts the run. And it changes nothing.
func TestDryRunShowsResolvedPlan(t *testing.T) {
	dir, _ := conflictModule(t)
	fake := fakeScanner(t, dir, conflictScan)
	before, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}

	var c capture
	c.start(t)
	code := run([]string{"-n", "-govulncheck", fake, "-dir", dir})
	out := c.out.String()
	if code != 1 {
		t.Fatalf("exit %d, want 1\nstdout: %s\nstderr: %s", code, out, c.err.String())
	}
	if !strings.Contains(out, "example.com/sys  v0.1.0 -> v0.3.0") {
		t.Errorf("the dry run plan does not carry the forced version:\n%s", out)
	}
	if !strings.Contains(out, "dry run: no changes made, 2 change(s) needed") {
		t.Errorf("the change count does not match the resolved plan:\n%s", out)
	}

	after, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if string(before) != string(after) {
		t.Errorf("go.mod changed during a dry run:\n%s", after)
	}
}

// A planned version whose go.mod cannot be fetched leaves the plan as it was;
// the run then fails inside go get, which is where the conflict becomes
// visible, and the note says the check did not happen.
func TestResolveFallsBackWhenMetaUnavailable(t *testing.T) {
	dir, _ := conflictModule(t)
	// A proxy with nothing in it and an empty module cache: the planned
	// versions cannot be read.
	t.Setenv("GOPROXY", "file://"+t.TempDir())
	t.Setenv("GOMODCACHE", t.TempDir())
	fake := fakeScanner(t, dir, conflictScan)

	var c capture
	c.start(t)
	code := run([]string{"-n", "-govulncheck", fake, "-dir", dir})
	out := c.out.String()
	if code != 1 {
		t.Fatalf("exit %d, want 1\nstdout: %s\nstderr: %s", code, out, c.err.String())
	}
	if !strings.Contains(out, "could not read its go.mod") {
		t.Errorf("no note about the skipped check:\n%s", out)
	}
	if !strings.Contains(out, "example.com/sys  v0.1.0 -> v0.2.0") {
		t.Errorf("the plan should keep the advisory minimum when it cannot be checked:\n%s", out)
	}
}

// goModMeta is the production metaFunc: it downloads a planned version's
// go.mod and hands it to go mod edit, so a require block is read the same way
// go get reads it.
func TestGoModMetaReadsAProxyModule(t *testing.T) {
	dir, _ := conflictModule(t)
	meta := goModMeta(&runner{dir: dir})

	m, err := meta("example.com/net", "v0.2.0")
	if err != nil {
		t.Fatalf("goModMeta: %v", err)
	}
	if len(m.requires) != 1 || m.requires[0].module != "example.com/sys" || m.requires[0].version != "v0.3.0" {
		t.Errorf("requires = %+v, want example.com/sys v0.3.0", m.requires)
	}
	if m.goVer != "1.22" {
		t.Errorf("goVer = %q, want 1.22", m.goVer)
	}

	// A module with no requirements is not an error.
	m, err = meta("example.com/sys", "v0.1.0")
	if err != nil {
		t.Fatalf("goModMeta: %v", err)
	}
	if len(m.requires) != 0 {
		t.Errorf("requires = %+v, want none", m.requires)
	}
}

// A version that cannot be fetched comes back as an error the caller turns
// into a note, never as an empty go.mod that would look like "no conflicts".
func TestGoModMetaFailsForAnUnfetchableModule(t *testing.T) {
	dir, _ := conflictModule(t)
	t.Setenv("GOPROXY", "file://"+t.TempDir())
	t.Setenv("GOMODCACHE", t.TempDir())

	_, err := goModMeta(&runner{dir: dir})("example.com/net", "v0.2.0")
	if err == nil {
		t.Fatal("expected an error for a module that is not in an empty proxy and cache")
	}
	if !strings.Contains(err.Error(), "example.com/net") {
		t.Errorf("error does not name the module: %v", err)
	}
}
