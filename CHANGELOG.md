# Changelog

## v0.3.2 — 2026-12-02

- **The plan no longer prints an empty `from` column.** When a finding names a
  module that is not in the build list (possible when the require lines stand in
  for a `go list -m all` that failed), the plan used to show `example.com/x  ->
  v1.2.3`. It now shows the version the finding was against, and adds a note
  that the module is not in the build list and that `go get` will add it. A
  version that is unknown for any other reason prints `(unknown)` instead of
  nothing.
- The install example pins `@v0.3.2`, not the long-superseded `@v0.2.0`.

## v0.3.1 — 2026-12-02

- **Clearer message when there is nothing to change.** An empty plan used to
  print `nothing to bump` whether no release clears the advisories or a flag
  had excluded the fix, which read like a failure in either case. It now says
  which: `no fix available: no released version clears these advisories` or
  `no change made: -no-modules excluded every fix the scan found` (naming the flags). Exit
  status is still 1 for both, since the build is still affected.
- Tests: the fix path is now covered end to end. `apply`, `verify` and the
  bump-build-test-rescan sequence were only ever exercised as dry runs. They now
  run for real against a `file://` module proxy in a temporary directory, so
  `go get`, `go mod tidy`, `go build`, `go test` and the rescan all happen with
  no network and no published modules. Coverage of statements went from 71.6%
  to 94.1%.
- Tests: added cases for the planning rules — the highest fix per module wins,
  an advisory reached by several call paths counts once, ranges that start above
  the current version and `last_affected` ranges give no fix, and each toolchain
  and SBOM version fallback.

## v0.3.0 — 2026-12-02

Still not a stable release. One breaking change, flagged below.

- **The scanner is now built in.** govulnmin used to need a `govulncheck` on
  PATH and, if there was none, ran `go run golang.org/x/vuln/cmd/govulncheck@latest`
  — a download on every scan, a version nobody pinned, and a toolchain
  requirement that came from the scanner rather than from the program. The
  scanner is now the `golang.org/x/vuln` library, compiled into the binary and
  run in process. Nothing needs to be installed, no scan downloads a scanner,
  and the version that scans is fixed by this module's `go.mod`.
- Consequence: the module now requires Go 1.26, which is what
  `golang.org/x/vuln` v1.10.0 needs (it was 1.22). Building govulnmin from
  source on an older toolchain is no longer possible. The released binaries are
  unaffected — they are built here.
- Consequence: the binary is about 10 MB, up from 2.8 MB (14 MB built from
  source, which keeps symbols), and the module now
  has dependencies where it had none.
- `-govulncheck` now names an external binary to run *instead of* the built-in
  scanner. It no longer describes a fallback: with no flag, there is no PATH
  lookup and no `go run`.
- Two scans in one run now use the same scanner and cannot disagree; the
  "scanner:" line reports govulnmin's own version.
- No telemetry: the embedded scan never opens Go's counters, so nothing is
  written to `~/.config/go/telemetry` (the `govulncheck` binary does start
  them).
- The vulnerability database is still fetched from `https://vuln.go.dev`, and
  `GOVULNDB` is honoured, so a `file://` database works for a closed network.
- CI: the Go matrix moves to 1.26.x and stable. The `vulncheck` workflow now
  runs `go run golang.org/x/vuln/cmd/govulncheck` at the version pinned in
  `go.mod`, so the standalone scanner and the built-in one cannot drift apart.

## v0.2.0 — 2026-12-01

Not yet a stable release.

- Fix a wrong plan for modules at v2 or later: a module at `example.com/x/v2`
  with a v3.0.0 fix was bumped to `v2@v3.0.0`, which `go get` rejects. Any fix
  whose major differs from the major in the module path is now reported as
  needing a new import path and a code change, and skipped.
- Say plainly, in the v0 to v1 case, that the module path is unchanged and
  print the `go get` that takes the bump; it is still left to the author,
  because v0 to v1 may change the API.
- Say what the fix is checked with (`go build` and `go test`) instead of
  "proves the fix", in the package doc, the usage text and the README.
- CI: cosign bumped from 3.1.5 to 3.1.6.

## v0.1.0 — 2026-11-24

First release.

- Scans a Go module with govulncheck, bumps affected modules and the
  toolchain to the lowest versions that fix each finding, then proves the
  result with go build, go test and a second scan.
- Default analysis is reachable-only, matching govulncheck; `-all` also
  fixes findings with no call path.
- Dry run (`-n`) exits 1 when there is something to fix; advisories with
  no applicable fix exit 1 too.
- Replaced modules are reported instead of bumped: editing the replace
  directive is the only thing that changes what gets built.
- Exit 0 means clean, 1 means work remains, 2 means error.
- Release binaries are signed with cosign (keyless, sigstore bundle) and
  attested by the release workflow; see "Verifying a release" in README.md.
