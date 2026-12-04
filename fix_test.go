package main

import (
	"archive/zip"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// These tests run a real fix rather than a dry run: a real go get, go mod
// tidy, go build, go test and rescan. So they need modules to download, and
// they must not touch the network. A file:// module proxy supplies them: it is
// a directory laid out the way GOPROXY expects, which is what makes the whole
// path testable offline.

// proxyModule adds one version of path to a file:// module proxy.
func proxyModule(t *testing.T, proxy, path, ver, source string) {
	t.Helper()
	proxyModuleMod(t, proxy, path, ver, "module "+path+"\n\ngo 1.22\n", source)
}

// proxyModuleMod is proxyModule with a caller-supplied go.mod, which is how a
// requirement on another module gets into the graph.
func proxyModuleMod(t *testing.T, proxy, path, ver, gomod, source string) {
	t.Helper()
	dir := filepath.Join(proxy, filepath.FromSlash(path), "@v")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	write := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(ver+".info", `{"Version":"`+ver+`","Time":"2026-01-02T03:04:05Z"}`)
	write(ver+".mod", gomod)

	writeZip(t, filepath.Join(dir, ver+".zip"), path, ver, gomod, source)

	list := filepath.Join(dir, "list")
	existing, _ := os.ReadFile(list)
	if err := os.WriteFile(list, append(existing, []byte(ver+"\n")...), 0o644); err != nil {
		t.Fatal(err)
	}
}

// writeZip writes the module zip a file:// proxy serves for one version.
func writeZip(t *testing.T, name, path, ver, gomod, source string) {
	t.Helper()
	f, err := os.Create(name)
	if err != nil {
		t.Fatal(err)
	}
	zw := zip.NewWriter(f)
	for file, content := range map[string]string{"go.mod": gomod, "dep.go": source} {
		w, err := zw.Create(path + "@" + ver + "/" + file)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := w.Write([]byte(content)); err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	if err := f.Close(); err != nil {
		t.Fatal(err)
	}
}

// depModule writes a module that imports example.com/dep@v0.1.0, plus a
// two-version proxy holding a fixed release.
func depModule(t *testing.T) (dir, proxy string) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake govulncheck is a shell script")
	}
	dir, proxy = t.TempDir(), t.TempDir()
	proxyModule(t, proxy, "example.com/dep", "v0.1.0",
		"package dep\n\nfunc Foo() int { return 1 }\n")
	// The fixed release keeps Foo, so the bump compiles and passes.
	proxyModule(t, proxy, "example.com/dep", "v0.2.0",
		"package dep\n\nfunc Foo() int { return 2 }\n\nfunc Bar() int { return 3 }\n")

	writeFile := func(name, content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	writeFile("go.mod", "module example.com/fx\n\ngo 1.22\n\nrequire example.com/dep v0.1.0\n")
	writeFile("fx.go", "package fx\n\nimport \"example.com/dep\"\n\nfunc Use() int { return dep.Foo() }\n")

	// Downloads come from the proxy, and nothing from sum.golang.org: the
	// test must pass with no network at all.
	t.Setenv("GOPROXY", "file://"+proxy)
	t.Setenv("GOSUMDB", "off")
	t.Setenv("GOFLAGS", "")
	t.Setenv("GONOSUMDB", "")
	return dir, proxy
}

// fakeScanner writes a govulncheck stand-in that replays scans[n-1] on its
// nth run, and returns its path.
func fakeScanner(t *testing.T, dir string, scans ...string) string {
	t.Helper()
	for i, s := range scans {
		if err := os.WriteFile(filepath.Join(dir, fmt.Sprintf("scan-%d.json", i+1)), []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	path := filepath.Join(dir, "govulncheck")
	script := `#!/bin/sh
dir=` + dir + `
n=$(cat "$dir/calls" 2>/dev/null || echo 0)
n=$((n + 1))
echo "$n" > "$dir/calls"
echo "scan $n" >&2
[ -f "$dir/scan-$n.json" ] || n=` + fmt.Sprint(len(scans)) + `
cat "$dir/scan-$n.json"
`
	if err := os.WriteFile(path, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	return path
}

const dirtyScan = `{"config":{"scanner_name":"govulncheck","scanner_version":"v1.8.0","go_version":"go1.25.0"}}
{"osv":{"id":"GO-TEST-0020","summary":"dep is vulnerable","affected":[{"package":{"name":"example.com/dep","ecosystem":"Go"},"ranges":[{"type":"SEMVER","events":[{"introduced":"0"},{"fixed":"0.2.0"}]}]}]}}
{"finding":{"osv":"GO-TEST-0020","fixed_version":"v0.2.0","trace":[{"module":"example.com/dep","version":"v0.1.0","package":"example.com/dep","function":"Foo"}]}}
`

const cleanScan = `{"config":{"scanner_name":"govulncheck","scanner_version":"v1.8.0","go_version":"go1.25.0"}}
`

// The whole point of the tool: bump, build, test, rescan, and report clean.
// This is the only test that runs apply and verify for real.
func TestFixBumpsAndVerifiesClean(t *testing.T) {
	dir, _ := depModule(t)
	fake := fakeScanner(t, dir, dirtyScan, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	out := c.out.String()
	for _, want := range []string{"rescanning", "clean: 0 advisories"} {
		if !strings.Contains(out, want) {
			t.Errorf("output has no %q:\n%s", want, out)
		}
	}

	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gomod), "example.com/dep v0.2.0") {
		t.Errorf("go.mod was not bumped:\n%s", gomod)
	}

	// Two scans, one before the bump and one after.
	if calls, _ := os.ReadFile(filepath.Join(dir, "calls")); strings.TrimSpace(string(calls)) != "2" {
		t.Errorf("scanned %q times, want 2", calls)
	}
}

// A bump that does not clear the advisory is not a success: the finding is
// listed and the exit status says so.
func TestRescanStillDirtyExitsOne(t *testing.T) {
	dir, _ := depModule(t)
	fake := fakeScanner(t, dir, dirtyScan, dirtyScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	if code != 1 {
		t.Fatalf("exit %d, want 1\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	out := c.out.String()
	if !strings.Contains(out, "1 advisory(s) remain") {
		t.Errorf("no remaining-advisory count:\n%s", out)
	}
	if !strings.Contains(out, "GO-TEST-0020") {
		t.Errorf("the surviving advisory is not named:\n%s", out)
	}
}

// A bump that breaks the build is a tool error, and the README promises the
// bumped go.mod stays in place so the diff can be read. Both have to hold.
func TestBrokenBumpExitsTwoAndKeepsGoMod(t *testing.T) {
	dir, proxy := depModule(t)
	// v0.2.0 without Foo: the caller's code no longer compiles.
	proxyModule(t, proxy, "example.com/dep", "v0.2.1", "package dep\n\nfunc Bar() int { return 3 }\n")
	brokenScan := strings.ReplaceAll(dirtyScan, `"fixed":"0.2.0"`, `"fixed":"0.2.1"`)

	fake := fakeScanner(t, dir, brokenScan, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	if code != 2 {
		t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	if !strings.Contains(c.err.String(), "still in go.mod") {
		t.Errorf("no advice about the leftover bump:\n%s", c.err.String())
	}
	gomod, _ := os.ReadFile(filepath.Join(dir, "go.mod"))
	if !strings.Contains(string(gomod), "example.com/dep v0.2.1") {
		t.Errorf("the failed bump was rolled back, but the README says it is not:\n%s", gomod)
	}
}

// When go list -m all cannot run, the require lines still describe the build
// well enough to plan from, and the run says which source it used.
func TestReadBuildFallsBackToRequireLines(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("the fake govulncheck is a shell script")
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(
		"module example.com/fx\n\ngo 1.22\n\nrequire example.com/unreachable v0.1.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "fx.go"), []byte("package fx\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	// No proxy: the require cannot be resolved, so go list -m all fails.
	t.Setenv("GOPROXY", "off")

	fake := fakeScanner(t, dir, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-n", "-govulncheck", fake, "-dir", dir})
	if code != 0 {
		t.Fatalf("exit %d, want 0\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	if !strings.Contains(c.out.String(), "go list -m all failed") {
		t.Errorf("the fallback was not announced:\n%s", c.out.String())
	}
}

// -h is help, not a failure: the CI smoke test relies on it.
func TestHelpExitsZero(t *testing.T) {
	var c capture
	c.start(t)
	if code := run([]string{"-h"}); code != 0 {
		t.Fatalf("exit %d, want 0", code)
	}
	if !strings.Contains(c.err.String(), "usage: govulnmin") {
		t.Errorf("no usage on stderr:\n%s", c.err.String())
	}
}

// A bump that compiles but fails the caller's tests is caught by the test run,
// not by the build, and is an error like any other failed verification.
func TestBumpThatFailsTestsExitsTwo(t *testing.T) {
	dir, _ := depModule(t)
	// The behaviour changed under the caller's feet: this test now fails.
	if err := os.WriteFile(filepath.Join(dir, "fx_test.go"), []byte(
		"package fx\n\nimport \"testing\"\n\nfunc TestUse(t *testing.T) {\n\tif Use() != 1 {\n\t\tt.Fatal(\"changed\")\n\t}\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	fake := fakeScanner(t, dir, dirtyScan, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	if code != 2 {
		t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	if !strings.Contains(c.err.String(), "still in go.mod") {
		t.Errorf("no advice about the leftover bump:\n%s", c.err.String())
	}
}

// The fallback path has to apply replace directives too: it is the same bug
// that go list -m all fixed, on the path taken when go list cannot run.
func TestReadBuildFallbackAppliesReplace(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"), []byte(
		"module example.com/fx\n\ngo 1.22\n\n"+
			"require example.com/dep v0.1.0\n\n"+
			"replace example.com/dep => example.com/other v0.9.0\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("GOPROXY", "off")

	b, err := readBuild(&runner{dir: dir})
	if err != nil {
		t.Fatal(err)
	}
	if got := b.modules["example.com/dep"]; got != "v0.9.0" {
		t.Errorf("modules[dep] = %q, want the replacement v0.9.0", got)
	}
	if got := b.replaced["example.com/dep"]; !strings.Contains(got, "example.com/other v0.9.0") {
		t.Errorf("replaced[dep] = %q, want the replacement named", got)
	}
}

// A planned version that go get cannot resolve (yanked, retracted, a typo in
// an advisory) fails the run instead of leaving go.mod half-edited.
func TestGoGetFailureExitsTwo(t *testing.T) {
	dir, _ := depModule(t)
	yankedScan := strings.ReplaceAll(dirtyScan, `"fixed":"0.2.0"`, `"fixed":"0.3.0"`)
	fake := fakeScanner(t, dir, yankedScan, cleanScan)

	var c capture
	c.start(t)
	code := run([]string{"-govulncheck", fake, "-dir", dir})
	if code != 2 {
		t.Fatalf("exit %d, want 2\nstdout: %s\nstderr: %s", code, c.out.String(), c.err.String())
	}
	if !strings.Contains(c.err.String(), "updating modules") {
		t.Errorf("error does not name the failed step:\n%s", c.err.String())
	}
}

// apply edits the toolchain directive first, with go mod edit, which does not
// need that toolchain to be installed: it only writes the line. Verify does
// the building.
func TestApplyWritesToolchainLine(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "go.mod"),
		[]byte("module example.com/fx\n\ngo 1.22\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	p := &plan{toolchain: &toolchainChange{from: "go1.25.0", to: "go1.26.11"}}
	if err := apply(&runner{dir: dir}, p); err != nil {
		t.Fatalf("apply: %v", err)
	}
	gomod, err := os.ReadFile(filepath.Join(dir, "go.mod"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(gomod), "toolchain go1.26.11") {
		t.Errorf("toolchain directive not written:\n%s", gomod)
	}
}

// A directory that is not a module is an error naming the step that failed.
func TestApplyToolchainFailure(t *testing.T) {
	p := &plan{toolchain: &toolchainChange{from: "go1.25.0", to: "go1.26.11"}}
	err := apply(&runner{dir: t.TempDir()}, p)
	if err == nil || !strings.Contains(err.Error(), "setting toolchain") {
		t.Fatalf("got %v, want a setting-toolchain error", err)
	}
}
