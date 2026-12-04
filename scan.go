package main

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strings"
	"time"

	vulnscan "golang.org/x/vuln/scan"
)

// govulncheck -json emits a stream of JSON objects: config, SBOM, osv,
// finding, summary. We read the "osv" entries (the advisories) and the
// "finding" records (what matched in this build).

type osvEntry struct {
	ID        string      `json:"id"`
	Summary   string      `json:"summary"`
	Published time.Time   `json:"published"`
	Affected  []osvAffect `json:"affected"`
}

type osvAffect struct {
	Package struct {
		Name      string `json:"name"`
		Ecosystem string `json:"ecosystem"`
	} `json:"package"`
	Ranges []struct {
		Type   string              `json:"type"`
		Events []map[string]string `json:"events"`
	} `json:"ranges"`
}

type finding struct {
	OSV          string  `json:"osv"`
	FixedVersion string  `json:"fixed_version"`
	Trace        []frame `json:"trace"`
}

type frame struct {
	Module   string `json:"module,omitempty"`
	Version  string `json:"version,omitempty"`
	Package  string `json:"package,omitempty"`
	Function string `json:"function,omitempty"`
}

// called reports whether govulncheck found a call path to vulnerable code.
// Findings without one are either module-level (the module is in the build
// graph) or package-level (the package is imported).
func (f finding) called() bool {
	return len(f.Trace) > 0 && f.Trace[0].Function != ""
}

func (f finding) where() string {
	if len(f.Trace) == 0 || f.Trace[0].Package == "" {
		return "module level"
	}
	t := f.Trace[0]
	if t.Function == "" {
		return t.Package
	}
	return t.Package + "." + t.Function
}

type scan struct {
	scanner   string
	toolchain string // the Go version govulncheck scanned, e.g. "go1.25.0"
	findings  []finding
	entries   map[string]*osvEntry
}

type scanMsg struct {
	OSV     *osvEntry `json:"osv"`
	Finding *finding  `json:"finding"`
	Config  *struct {
		ScannerName    string `json:"scanner_name"`
		ScannerVersion string `json:"scanner_version"`
		GoVersion      string `json:"go_version"`
	} `json:"config"`
	SBOM *struct {
		GoVersion string `json:"go_version"`
	} `json:"SBOM"`
}

// scanVulns scans pkgs and parses the resulting JSON stream. When bin is set
// it runs that govulncheck; otherwise the scanner compiled into this binary
// runs in-process, so a scan needs no govulncheck on PATH, no download and no
// "go run": the version that scans is the version fixed in go.mod.
func scanVulns(r *runner, bin string, level string, pkgs []string) (*scan, error) {
	if bin != "" {
		s, err := scanVulnsExternal(r, bin, pkgs)
		if err == nil {
			return s, nil
		}
		// An external wrapper decides its own flags, so a module-level
		// retry cannot be ordered from here; but a wrapper that passes its
		// arguments through does accept different package patterns.
		if retry, ok := patternFallback(pkgs, err); ok {
			r.note("scan failed, retrying with %s: %v", strings.Join(retry.pkgs, " "), err)
			return scanVulnsExternal(r, bin, retry.pkgs)
		}
		return nil, err
	}
	s, err := scanVulnsEmbedded(r, level, pkgs)
	if err == nil {
		return s, nil
	}
	if retry, ok := scanFallback(level, pkgs, err); ok {
		r.note("scan failed, retrying with -scan %s %s: %v", retry.level, strings.Join(retry.pkgs, " "), err)
		return scanVulnsEmbedded(r, retry.level, retry.pkgs)
	}
	return nil, err
}

// scanRetry is a second attempt at a scan that failed to load packages.
type scanRetry struct {
	level string
	pkgs  []string
}

// patternFallback retries a failed scan with explicit ./... packages. The
// corpus runs found this shape often: library modules whose root directory
// has no Go files (golang.org/x/mod, x/crypto, google/uuid, and more), which
// fail when the scanner is pointed at a single package.
func patternFallback(pkgs []string, err error) (scanRetry, bool) {
	if !isNoGoFiles(err) || samePkgs(pkgs, []string{"./..."}) {
		return scanRetry{}, false
	}
	return scanRetry{pkgs: []string{"./..."}}, true
}

// scanFallback is the embedded-scanner version. A module-level scan accepts
// no patterns at all and loads only the root package, so it cannot be saved
// by different packages; dropping to a package-level scan does work and, like
// a module scan, reports no call paths.
func scanFallback(level string, pkgs []string, err error) (scanRetry, bool) {
	if !isNoGoFiles(err) {
		return scanRetry{}, false
	}
	if level == "module" {
		return scanRetry{level: "package", pkgs: []string{"./..."}}, true
	}
	if level == "" && !samePkgs(pkgs, []string{"./..."}) {
		return scanRetry{pkgs: []string{"./..."}}, true
	}
	return scanRetry{}, false
}

// isNoGoFiles reports whether err is govulncheck failing to load a package
// because its directory holds no Go files.
func isNoGoFiles(err error) bool {
	return err != nil && strings.Contains(err.Error(), "no Go files in ")
}

func samePkgs(a, b []string) bool {
	return strings.Join(a, " ") == strings.Join(b, " ")
}

// friendlyScanError rewrites scanner failures that have an obvious cause the
// caller can act on. Everything else comes back as govulncheck wrote it.
func friendlyScanError(msg string) error {
	// go list refuses a module whose go directive needs a newer toolchain
	// than the one running. Tell the caller how to get one.
	if m := toolchainMismatch.FindStringSubmatch(msg); m != nil {
		return fmt.Errorf("this module requires go >= %s but the scanner runs go %s; rerun with a newer toolchain, for example GOTOOLCHAIN=go%s", m[1], m[2], m[1])
	}
	// A wrapper that drops its arguments makes govulncheck scan with no
	// package pattern, which a module-level scan then rejects.
	if strings.Contains(msg, "patterns are not accepted for module only scanning") {
		return fmt.Errorf("govulncheck rejected the package patterns; a -govulncheck wrapper must pass its arguments through (\"$@\"), and a module-level scan accepts no patterns at all")
	}
	return fmt.Errorf("govulncheck failed: %s", firstLines(msg, 20))
}

var toolchainMismatch = regexp.MustCompile(`requires go >= (\d+\.\d+\.\d+) \(running go ([\d.]+)`)

func scanArgs(dir, level string, pkgs []string) []string {
	args := []string{"-json"}
	if level != "" {
		args = append(args, "-scan", level)
	}
	if dir != "" {
		args = append(args, "-C", dir)
	}
	// A module-level scan accepts no patterns and loads the module as a
	// whole, so pkgs is dropped rather than handed to govulncheck.
	if level == "module" {
		return args
	}
	return append(args, pkgs...)
}

// scanArgs is the govulncheck command line for a directory and set of
// packages. -C is govulncheck's "change to dir first", which is what makes an
// in-process scan look at the same module an external one would.
// scanVulnsEmbedded runs the scanner in this process. Findings are not an
// error: in JSON mode govulncheck reports them in the stream and exits 0, so
// only a real failure comes back as an error.
func scanVulnsEmbedded(r *runner, level string, pkgs []string) (*scan, error) {
	if r.verbose {
		r.note("scanning with the built-in scanner")
	}
	var stdout, stderr bytes.Buffer
	cmd := vulnscan.Command(context.Background(), scanArgs(r.dir, level, pkgs)...)
	cmd.Env = os.Environ()
	// govulncheck asks "go env GOVERSION" to learn which Go it is scanning,
	// and that child runs in the caller's directory, not the module's. When
	// the two differ — a GOTOOLCHAIN switch, or govulnmin run from elsewhere
	// with -dir — it types stdlib as the wrong language version and fails
	// with "requires go1.23 or later". Answer the question here instead.
	if !hasEnv(cmd.Env, "GOVERSION") {
		if v, err := r.output("go", "env", "GOVERSION"); err == nil {
			cmd.Env = append(cmd.Env, "GOVERSION="+strings.TrimSpace(v))
		}
	}
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Start()
	if err == nil {
		err = cmd.Wait()
	}
	if err != nil {
		var ec interface{ ExitCode() int }
		if !errors.As(err, &ec) || ec.ExitCode() != 3 {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, friendlyScanError(msg)
		}
	}
	return parseScan(bytes.NewReader(stdout.Bytes()))
}

// hasEnv reports whether key is set in an env slice.
func hasEnv(env []string, key string) bool {
	for _, e := range env {
		if strings.HasPrefix(e, key+"=") {
			return true
		}
	}
	return false
}

// scanVulnsExternal runs a govulncheck binary the caller named, which is how
// an old or unfamiliar scanner gets used against this code. A non-zero exit
// status is not necessarily an error: in text mode govulncheck exits 3 when it
// finds something.
func scanVulnsExternal(r *runner, bin string, pkgs []string) (*scan, error) {
	args := append([]string{"-json"}, pkgs...)

	cmd := exec.Command(bin, args...)
	cmd.Dir = r.dir
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, err
	}
	var stderr strings.Builder
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("running %s: %w", bin, err)
	}

	s, perr := parseScan(stdout)
	if perr != nil {
		_ = cmd.Wait()
		return nil, perr
	}
	if err := cmd.Wait(); err != nil {
		if ee, ok := err.(*exec.ExitError); !ok || ee.ExitCode() != 3 {
			msg := strings.TrimSpace(stderr.String())
			if msg == "" {
				msg = err.Error()
			}
			return nil, friendlyScanError(msg)
		}
	}
	return s, nil
}

// parseScan reads a govulncheck -json stream.
func parseScan(r io.Reader) (*scan, error) {
	s := &scan{entries: map[string]*osvEntry{}}
	dec := json.NewDecoder(bufio.NewReaderSize(r, 1<<20))
	for {
		var m scanMsg
		if err := dec.Decode(&m); err == io.EOF {
			return s, nil
		} else if err != nil {
			return nil, fmt.Errorf("parsing govulncheck output: %w", err)
		}
		switch {
		case m.Config != nil:
			v := m.Config.ScannerVersion
			if !strings.HasPrefix(v, "v") {
				v = "v" + v
			}
			s.scanner = m.Config.ScannerName + "@" + v
			s.toolchain = m.Config.GoVersion
		case m.SBOM != nil && s.toolchain == "":
			s.toolchain = m.SBOM.GoVersion
		case m.OSV != nil:
			s.entries[m.OSV.ID] = m.OSV
		case m.Finding != nil:
			s.findings = append(s.findings, *m.Finding)
		}
	}
}

type modChange struct {
	module string
	from   string
	to     string
	osvs   []string
	// minTo is the advisory minimum, set only when resolveVersions had to
	// raise to above it; raisedBy names the planned versions that forced it.
	minTo    string
	raisedBy []string
}

type toolchainChange struct {
	from string
	to   string
	osvs []string
}

type plan struct {
	findings  int // distinct advisories to fix
	called    int // of those, how many have a call path
	skipped   int // findings left alone because they have no call path
	modules   []modChange
	toolchain *toolchainChange
	notes     []string
}

// planOpts holds the decisions that keep a planned fix from being applied.
// Zero values mean no filtering.
type planOpts struct {
	all           bool
	grace         time.Duration
	ignoreModules map[string]bool
	clock         func() time.Time
}

func (o planOpts) now() time.Time {
	if o.clock != nil {
		return o.clock()
	}
	return time.Now()
}

// buildPlan works out the smallest set of bumps that clears the findings: one
// module bump per affected module, plus a toolchain bump for standard library
// findings, each to the lowest fixed version above what the build uses.
func buildPlan(s *scan, b *build, includeAll bool) *plan {
	return planFixes(s, b, planOpts{all: includeAll})
}

// planFixes is buildPlan with the optional filters applied: -grace-days and
// -ignore-modules both leave the advisory reported but skip its fix.
func planFixes(s *scan, b *build, o planOpts) *plan {
	p := &plan{}

	// One bump per module has to clear every advisory for it, so keep the
	// highest of the per-advisory minimum fixed versions.
	target := map[string]version{}
	fromVer := map[string]string{} // the version to bump each module from
	osvs := map[string][]string{}
	unfixable := map[string]bool{}
	seen := map[string]bool{}
	inGrace := map[string]bool{}

	for _, f := range s.findings {
		if !o.all && !f.called() {
			if !seen[f.OSV] {
				seen[f.OSV] = true
				p.skipped++
			}
			continue
		}
		if !seen[f.OSV] {
			seen[f.OSV] = true
			p.findings++
			if f.called() {
				p.called++
			}
		}
		entry := s.entries[f.OSV]
		if entry == nil {
			unfixable[f.OSV] = true
			continue
		}
		// An advisory published within the grace period is left alone: it is
		// too young to trust, and may still be retracted. It stays reported.
		if inGrace[f.OSV] {
			continue
		}
		if o.grace > 0 && entry != nil && !entry.Published.IsZero() {
			age := o.now().Sub(entry.Published)
			if age >= 0 && age < o.grace {
				inGrace[f.OSV] = true
				p.notes = append(p.notes, fmt.Sprintf(
					"%s: published %s ago, within the %s grace period; not fixed (-grace-days %d)",
					f.OSV, ageString(age), ageString(o.grace), int(o.grace.Hours()/24)))
				continue
			}
		}
		mod, curRaw := b.affectedModule(f, entry)
		if mod == "" {
			unfixable[f.OSV] = true
			continue
		}
		curVer, ok := parseVersion(curRaw)
		if !ok {
			unfixable[f.OSV] = true
			continue
		}
		fixed, ok := nextFixed(entry, mod, curVer)
		if !ok {
			unfixable[f.OSV] = true
			continue
		}
		if t, dup := target[mod]; !dup || compareVersion(fixed, t) > 0 {
			target[mod] = fixed
		}
		if fromVer[mod] == "" {
			fromVer[mod] = curRaw
		}
		if !contains(osvs[mod], f.OSV) {
			osvs[mod] = append(osvs[mod], f.OSV)
		}
	}

	mods := make([]string, 0, len(target))
	for m := range target {
		mods = append(mods, m)
	}
	sort.Strings(mods)

	for _, mod := range mods {
		v := target[mod]
		list := dedupe(osvs[mod])
		// An ignored module is left at its current version; the advisory
		// stays reported, so the build is not called clean.
		if o.ignoreModules[mod] {
			fix := "v" + v.String()
			if mod == "stdlib" {
				fix = "go" + v.String()
			}
			p.notes = append(p.notes, fmt.Sprintf(
				"%s: ignored by -ignore-modules; the fix would be %s",
				mod, fix))
			continue
		}
		if mod == "stdlib" {
			p.toolchain = &toolchainChange{
				from: b.toolchainVersion(),
				to:   "go" + v.String(),
				osvs: list,
			}
			continue
		}
		// A replace directive decides what is built, so bumping the require
		// line would not change the compiled code.
		if why, ok := b.replaced[mod]; ok {
			p.notes = append(p.notes, fmt.Sprintf(
				"%s: replaced by %s in go.mod; fixed by editing the replace directive, since a version bump would not change what is built",
				mod, why))
			continue
		}
		cur, _ := parseVersion(b.modules[mod])
		// From v2 on, the major version is part of the module path
		// (example.com/x/v2, gopkg.in/y.v2), so a fix in a newer major is
		// not a bump: go get would reject the version, and the import paths
		// in the code would have to change too.
		if v.major >= 2 && v.major != moduleMajor(mod) {
			p.notes = append(p.notes, fmt.Sprintf(
				"%s: the only fix is v%s, a new major version; skipping (needs a new module path and a code change)",
				mod, v.String()))
			continue
		}
		// v0 and v1 share one module path, so go get would take this bump,
		// but a major version jump usually comes with API changes. That is
		// the caller's decision, so say which version is needed and stop.
		if moduleMajor(mod) == 0 && cur.major == 0 && v.major >= 1 {
			p.notes = append(p.notes, fmt.Sprintf(
				"%s: the only fix is v%s, a major version above the one in use; skipping (the module path is unchanged, but v0 to v1 can change the API; go get %s@v%s takes it)",
				mod, v.String(), mod, v.String()))
			continue
		}
		// fromVer holds the version the build uses, or the one the finding
		// was against when the module is not in the build list. Either way it
		// is the version to bump from, so the plan never prints an empty one.
		if _, inBuild := b.modules[mod]; !inBuild {
			p.notes = append(p.notes, fmt.Sprintf(
				"%s: not in the build list for these packages; go get will add it at v%s",
				mod, v.String()))
		}
		p.modules = append(p.modules, modChange{
			module: mod,
			from:   fromVer[mod],
			to:     "v" + v.String(),
			osvs:   list,
		})
	}

	for id := range unfixable {
		p.notes = append(p.notes, fmt.Sprintf("%s: no fixed version applies to this build; skipped", id))
	}
	p.notes = append(p.notes, mainModuleAdvisories(s, b)...)
	sort.Strings(p.notes)
	return p
}

// ageString renders a duration for a note: whole days as days, anything else
// as Go's duration format.
func ageString(d time.Duration) string {
	if d >= 24*time.Hour && d%(24*time.Hour) == 0 {
		return fmt.Sprintf("%d days", int64(d/(24*time.Hour)))
	}
	return d.String()
}

// mainModuleAdvisories reports advisories whose affected module is the main
// module itself. govulncheck never emits findings for the main module, so an
// advisory against this very module would otherwise be invisible; a note is
// the only honest output, since no version bump of a dependency fixes it.
func mainModuleAdvisories(s *scan, b *build) []string {
	if b.path == "" {
		return nil
	}
	var ids []string
	for id, e := range s.entries {
		for _, a := range e.Affected {
			if a.Package.Name == b.path {
				ids = append(ids, fmt.Sprintf(
					"%s: the main module itself is affected by this advisory; a dependency bump cannot fix it, release a new version of %s instead",
					id, b.path))
				break
			}
		}
	}
	sort.Strings(ids)
	return ids
}

// affectedModule finds the module a finding belongs to and the version of it
// in the current build.
func (b *build) affectedModule(f finding, e *osvEntry) (string, string) {
	if len(f.Trace) > 0 && f.Trace[0].Module != "" {
		m := f.Trace[0].Module
		if m == "stdlib" {
			return "stdlib", b.toolchainVersion()
		}
		if v, ok := b.modules[m]; ok {
			return m, v
		}
		return m, f.Trace[0].Version
	}
	// No trace: the advisory names the affected module.
	for _, a := range e.Affected {
		switch name := a.Package.Name; name {
		case "stdlib":
			return "stdlib", b.toolchainVersion()
		case "":
		default:
			if v, ok := b.modules[name]; ok {
				return name, v
			}
		}
	}
	return "", ""
}

// nextFixed returns the lowest "fixed" version in the advisory for module that
// is above cur, taken only from a range that actually contains cur. The same
// advisory can list several fix ranges, one per release branch.
func nextFixed(e *osvEntry, module string, cur version) (version, bool) {
	var best version
	found := false
	for _, a := range e.Affected {
		if !sameModule(module, a.Package.Name) {
			continue
		}
		for _, rg := range a.Ranges {
			active := true // affected from the beginning until the first event
			for _, ev := range rg.Events {
				if s, ok := ev["introduced"]; ok {
					if v, ok := parseVersion(s); ok {
						active = compareVersion(v, cur) <= 0
					}
				}
				if s, ok := ev["fixed"]; ok {
					if !active {
						continue
					}
					active = false
					v, ok := parseVersion(s)
					if !ok || compareVersion(v, cur) <= 0 {
						continue
					}
					if !found || compareVersion(v, best) < 0 {
						best, found = v, true
					}
				}
				if _, ok := ev["last_affected"]; ok {
					active = false
				}
			}
		}
	}
	return best, found
}

func sameModule(module, pkg string) bool {
	if module == "stdlib" {
		return pkg == "stdlib"
	}
	return pkg == module
}

func dedupe(in []string) []string {
	sort.Strings(in)
	out := in[:0]
	for i, s := range in {
		if i == 0 || s != in[i-1] {
			out = append(out, s)
		}
	}
	return out
}

func contains(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

func (p *plan) empty() bool {
	return len(p.modules) == 0 && p.toolchain == nil
}
