// Command govulnmin fixes Go vulnerabilities with the smallest possible version
// bumps, then runs go build and go test to check the result.
//
// The govulncheck scanner is compiled in, so scanning needs neither a
// govulncheck on PATH nor a download, and the scanner version is fixed by
// go.mod. It works out the lowest fixed version for each affected module and
// for the Go toolchain, applies those bumps, runs go build and go test, and
// scans again. If any finding survives, it exits 1. A dry run
// exits 1 too when the plan is not empty, so it can be used as a check.
package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"
)

const usage = `govulnmin - minimal-fix Go vulnerabilities

usage: govulnmin [flags] [packages]

It scans with govulncheck, bumps only to the lowest version that fixes each
finding, then runs go build and go test and scans again to check the result.

flags:
  -n              dry run: print the plan, change nothing, exit 1 if there
                  is something to fix
  -all            also fix findings without a call path (default matches
                  govulncheck: only findings with a call path)
  -no-modules     do not touch module versions
  -no-toolchain   do not touch the go/toolchain directives
  -grace-days n   do not fix advisories published within the last n days;
                  they are reported and keep the exit status at 1, but the
                  version bump is skipped (idea and name after
                  govulncheck issue 56157 and govulnselfcheck's grace period)
  -ignore-modules m  comma-separated module paths whose versions are left
                  alone; repeatable. "stdlib" skips the toolchain bump.
                  Affected advisories stay reported.
  -dir string     module directory (default ".")
  -scan level     scan level for the built-in scanner: symbol (default),
                  package, or module. Lower levels use less memory and find
                  fewer things: a package or module scan reports no call
                  paths, so -all is needed to fix what they find.
  -govulncheck s  external govulncheck binary to run instead of the scanner
                  built into this binary
  -v              echo each command

exit status: 0 clean, or fixed and verified clean
             1 advisories remain, including a dry run with work to do
             2 error: bad flags, scan failed, go get failed, build or test failed
`

var (
	outW io.Writer = os.Stdout
	errW io.Writer = os.Stderr
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	fs := flag.NewFlagSet("govulnmin", flag.ContinueOnError)
	fs.SetOutput(errW)
	fs.Usage = func() { fmt.Fprint(errW, usage) }

	dryRun := fs.Bool("n", false, "dry run")
	all := fs.Bool("all", false, "also fix findings without a call path")
	noModules := fs.Bool("no-modules", false, "skip module fixes")
	noToolchain := fs.Bool("no-toolchain", false, "skip toolchain fixes")
	dir := fs.String("dir", ".", "module directory")
	graceDays := fs.Int("grace-days", 0, "skip fixes for advisories published within the last n days")
	ignoreList := fs.String("ignore-modules", "", "comma-separated module paths to leave untouched (repeatable)")
	scan := fs.String("scan", "", "scan level for the built-in scanner: symbol, package, or module (default symbol)")
	gvc := fs.String("govulncheck", "", "govulncheck binary")
	verbose := fs.Bool("v", false, "verbose")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	pkgs := fs.Args()
	if len(pkgs) == 0 {
		pkgs = []string{"./..."}
	}
	switch *scan {
	case "", "symbol", "package", "module":
	default:
		fmt.Fprintf(errW, "govulnmin: -scan must be symbol, package, or module, not %q\n", *scan)
		return 2
	}
	if *graceDays < 0 {
		fmt.Fprintln(errW, "govulnmin: -grace-days cannot be negative")
		return 2
	}
	ignoreModules := map[string]bool{}
	for _, part := range strings.Split(*ignoreList, ",") {
		if m := strings.TrimSpace(part); m != "" {
			ignoreModules[m] = true
		}
	}

	r := &runner{dir: *dir, verbose: *verbose}
	code, err := fix(r, options{
		dryRun:        *dryRun,
		all:           *all,
		noModules:     *noModules,
		noToolchain:   *noToolchain,
		grace:         time.Duration(*graceDays) * 24 * time.Hour,
		ignoreModules: ignoreModules,
		govulncheck:   *gvc,
		scan:          *scan,
		pkgs:          pkgs,
	})
	if err != nil {
		fmt.Fprintf(errW, "govulnmin: %v\n", err)
		if code == 0 {
			code = 2
		}
	}
	return code
}

type options struct {
	dryRun        bool
	all           bool
	noModules     bool
	noToolchain   bool
	grace         time.Duration
	ignoreModules map[string]bool
	govulncheck   string
	scan          string
	pkgs          []string
}

func fix(r *runner, o options) (int, error) {
	b, err := readBuild(r)
	if err != nil {
		return 2, err
	}

	fmt.Fprintf(outW, "scanning %s with %s\n", b.path, b.toolchainVersion())
	s, err := scanVulns(r, o.govulncheck, o.scan, o.pkgs)
	if err != nil {
		return 2, err
	}
	if s.scanner != "" {
		fmt.Fprintf(outW, "scanner: %s\n", s.scanner)
	}

	p := planFixes(s, b, planOpts{
		all:           o.all,
		grace:         o.grace,
		ignoreModules: o.ignoreModules,
	})
	if !o.all && p.skipped > 0 {
		p.notes = append(p.notes,
			fmt.Sprintf("%d advisory(s) have no call path in this build; -all would include them",
				p.skipped))
	}
	// Remember whether the scan found anything to change before the flags
	// remove it, so an empty plan can say which of the two it is.
	planned := !p.empty()
	if o.noToolchain {
		p.toolchain = nil
	}
	if o.noModules {
		p.modules = nil
	}
	// The per-module minimums are not necessarily a set go get will accept: a
	// planned version's own go.mod can require another planned module higher,
	// and go get pins everything it is given. Make the plan coherent before
	// printing it, so a dry run shows what a real run would do.
	resolveVersions(p, goModMeta(r), b.goVer)

	if p.findings == 0 {
		if p.skipped > 0 {
			fmt.Fprintf(outW, "clean: no advisories with a call path (%d skipped; -all includes them)\n", p.skipped)
		} else {
			fmt.Fprintln(outW, "clean: no advisories")
		}
		return 0, nil
	}
	fmt.Fprintf(outW, "%d advisory(s), %d with a call path\n", p.findings, p.called)
	if !p.empty() {
		printPlan(p)
	}
	printNotes(p)
	if p.empty() {
		// Advisories remain, so this is not a clean result; either nothing
		// released clears them or the flags removed the fix. Say which, and
		// keep exit 1 either way: the build is still affected.
		fmt.Fprintln(outW)
		if planned {
			fmt.Fprintf(outW, "no change made: %s excluded every fix the scan found\n", excludedFlags(o))
			fmt.Fprintf(outW, "%d advisory(s) still affect this build\n", p.findings)
		} else {
			fmt.Fprintf(outW, "no fix available: no released version clears these advisories\n")
			fmt.Fprintf(outW, "nothing was changed; %d advisory(s) still affect this build\n", p.findings)
		}
		return 1, nil
	}

	if o.dryRun {
		fmt.Fprintf(outW, "\ndry run: no changes made, %d change(s) needed\n", p.changes())
		return 1, nil
	}

	if err := apply(r, p); err != nil {
		return 2, err
	}
	return verify(r, o)
}

// excludedFlags names the flags that removed a planned change, for the message
// printed when they leave nothing to do.
func excludedFlags(o options) string {
	var parts []string
	if o.noModules {
		parts = append(parts, "-no-modules")
	}
	if o.noToolchain {
		parts = append(parts, "-no-toolchain")
	}
	if o.grace > 0 {
		parts = append(parts, "-grace-days")
	}
	if len(o.ignoreModules) > 0 {
		parts = append(parts, "-ignore-modules")
	}
	return strings.Join(parts, " and ")
}

func apply(r *runner, p *plan) error {
	// The toolchain first: a newer Go can change module selection, and it is
	// what compiles everything that follows.
	if p.toolchain != nil {
		if err := r.run("go", "mod", "edit", "-toolchain="+p.toolchain.to); err != nil {
			return fmt.Errorf("setting toolchain to %s: %w", p.toolchain.to, err)
		}
	}
	if len(p.modules) > 0 {
		args := []string{"get"}
		for _, m := range p.modules {
			args = append(args, m.module+"@"+m.to)
		}
		if err := r.run("go", args...); err != nil {
			return fmt.Errorf("updating modules: %w", err)
		}
		// go get may have picked up newer indirect requirements; tidy keeps
		// go.sum honest.
		if err := r.run("go", "mod", "tidy"); err != nil {
			return fmt.Errorf("go mod tidy: %w", err)
		}
	}
	return nil
}

func verify(r *runner, o options) (int, error) {
	if err := r.run("go", append([]string{"build"}, o.pkgs...)...); err != nil {
		return 2, fmt.Errorf("%w\n\nthe version bumps are still in go.mod; check the diff with \"git diff go.mod go.sum\"", err)
	}
	if err := r.run("go", append([]string{"test"}, o.pkgs...)...); err != nil {
		return 2, fmt.Errorf("%w\n\nthe version bumps are still in go.mod; check the diff with \"git diff go.mod go.sum\"", err)
	}

	fmt.Fprintln(outW, "rescanning")
	s, err := scanVulns(r, o.govulncheck, o.scan, o.pkgs)
	if err != nil {
		return 2, err
	}
	left := 0
	seen := map[string]bool{}
	for _, f := range s.findings {
		if !o.all && !f.called() {
			continue
		}
		if seen[f.OSV] {
			continue
		}
		seen[f.OSV] = true
		left++
		fmt.Fprintf(outW, "  %s  %s  %s\n", f.OSV, f.where(), f.FixedVersion)
	}
	if left > 0 {
		fmt.Fprintf(outW, "\n%d advisory(s) remain\n", left)
		return 1, nil
	}
	fmt.Fprintln(outW, "clean: 0 advisories")
	return 0, nil
}

// changes counts the edits apply would make.
func (p *plan) changes() int {
	n := len(p.modules)
	if p.toolchain != nil {
		n++
	}
	return n
}

func printPlan(p *plan) {
	fmt.Fprintln(outW)
	if p.toolchain != nil {
		fmt.Fprintf(outW, "  %s  %s -> %s  %s\n", "toolchain", p.toolchain.from, p.toolchain.to, osvList(p.toolchain.osvs))
		if from, ok := parseVersion(p.toolchain.from); ok {
			if to, ok := parseVersion(p.toolchain.to); ok && (from.major != to.major || from.minor != to.minor) {
				fmt.Fprintf(outW, "             no fix exists for Go %d.%d; the lowest fixed release is %s\n", from.major, from.minor, p.toolchain.to)
			}
		}
	}
	for _, m := range p.modules {
		if m.from == "" { // no version known for the module
			fmt.Fprintf(outW, "  %s  (unknown) -> %s  %s\n", m.module, m.to, osvList(m.osvs))
		} else {
			fmt.Fprintf(outW, "  %s  %s -> %s  %s\n", m.module, m.from, m.to, osvList(m.osvs))
		}
		if len(m.raisedBy) > 0 {
			// A version above the advisory minimum is not a bigger fix than
			// the scan asked for; it is the smallest one go get will accept.
			fmt.Fprintf(outW, "             raised from %s: required by %s\n",
				m.minTo, strings.Join(m.raisedBy, ", "))
		}
	}
}

// osvList keeps the column readable when an advisory covers many packages.
func osvList(ids []string) string {
	if len(ids) <= 3 {
		return "(" + strings.Join(ids, ", ") + ")"
	}
	return fmt.Sprintf("(%s and %d more)", strings.Join(ids[:3], ", "), len(ids)-3)
}

func printNotes(p *plan) {
	if len(p.notes) == 0 {
		return
	}
	fmt.Fprintln(outW)
	for _, n := range p.notes {
		fmt.Fprintf(outW, "note: %s\n", n)
	}
}
