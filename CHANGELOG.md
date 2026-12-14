# Changelog

## v0.4.4 — 2026-12-14

Nothing govulnmin does has changed: this release is the release workflow's toolchain pins and the scanner dependency.

- goreleaser is pinned to v2.20.6 (was v2.20.5).
- The scanner dependency golang.org/x/vuln moves to v1.11.0 (was v1.10.0). The
  only commit between the two tags updates x/ dependencies to their latest
  tagged versions, so the scan logic is unchanged.

## v0.4.3 — 2026-12-08

Nothing govulnmin does has changed: this release is the release workflow's toolchain pins.

- The release workflow builds with Go 1.27.5 (was 1.27.4). Patch releases
  include security fixes to the standard library, and a release binary is the
  one artifact a user runs without re-scanning it themselves.
- goreleaser is pinned to v2.20.5 (was v2.20.3). v2.20.4 fixes
  [GHSA-9r5f-rcwj-xjr9](https://github.com/goreleaser/goreleaser/security/advisories/GHSA-9r5f-rcwj-xjr9):
  a Docker v2 build whose args carry templated secrets logged them unredacted
  at error level when the build failed. govulnmin builds no Docker images, so
  the exposure is the release workflow's, not this repo's data, but the pin is
  a one-line change either way.

## v0.4.2 — 2026-12-04

- **The plan is made coherent before it is applied.** Minimal per module is not a
  set `go get` will accept: it pins every module named on its command line, so a
  planned version that another planned version requires higher makes it refuse
  the whole command and change nothing (`golang.org/x/net@v0.62.0 requires
  golang.org/x/sys@v0.49.0, not golang.org/x/sys@v0.44.0`). govulnmin now reads
  the `go.mod` of each planned version out of the module cache and raises the
  plan to a fixpoint, so one `go get` is enough. A raised version prints above
  its module line as `raised from v0.44.0: required by golang.org/x/net
  v0.62.0`, because a version above the advisory minimum the scan asked for is
  the smallest one `go get` will take, not a bigger fix than requested. Only
  planned modules can conflict with each other, so nothing else is considered.
- A planned version whose `go` directive is above this module's is noted: `go
  get` raises the `go` directive to take it, and cannot when `GOTOOLCHAIN` pins
  an older toolchain.
- An unreadable `go.mod` (empty cache, `GOPROXY=off`) is a note, not an error:
  the plan is left as it was and `go get` reports the conflict itself.
- A dry run now reads that metadata too, so `-n` prints the plan a real run
  would apply; it may download module metadata but still writes nothing.
- Documented in Limitations: a minimal bump can stop at a release that a newer
  advisory does not clear. The rescan reports it and exits 1, and a second run
  takes the next bump.

## v0.4.1 — 2026-12-03

Nothing govulnmin does has changed: this release is the workflow, packaging and
documentation around it, and it is the first one published as an immutable
release.

- **Releases are immutable.** GitHub freezes the tag and the assets once a
  release is published, so the files a reader verifies stay the files that were
  signed. GoReleaser already creates the release as a draft, uploads everything
  and publishes last, which is the order immutability requires;
  `release.preflight.fail_on_error` now aborts the run before the build when the
  tag is already published and cannot be updated. A published tag name can no
  longer be reused, so a release that turns out to be wrong is deleted and
  retracted in `go.mod` instead of replaced, and the fix ships under the next
  number.
- **The release tag is checked before anything is built.**
  `.github/scripts/check-release-tag.sh` rejects a tag that is not strict
  semver, that does not point at a commit on `main`, that does not sort above
  the highest existing tag, or that jumps the version (`v0.50.0` for `v0.5.0`,
  a minor bump not starting at `.0`, a skipped patch). A deliberate jump passes
  with `ALLOW_JUMPS=1` or a `Release-Jump: <reason>` line in the tagged commit.
  It reads tags and history only, so the workflow's read-only default covers it.
- **`SECURITY.md`.** Reports belong in a public issue; email is for the narrow
  class that should not be public yet. No response-time commitment, and it says
  what is in scope (the tool, not Go advisories).
- CI: the release workflow moved its write scopes from the top of the file to
  the one job that needs them, leaving a `contents: read` default. OpenSSF
  Scorecard's Token-Permissions check now passes.

## v0.4.0 — 2026-12-02

- **New `-grace-days n` flag** skips the version bump for advisories published within the
  last n days. A fresh advisory is the one most likely to be retracted hours later, and its
  fix is the one least tested, so the plan leaves the module alone and prints a `note:` line
  instead; the advisory is still counted and the exit status is still 1. The idea, name and
  "grace is a courtesy, not a hole" semantics follow `govulnselfcheck`'s grace period and the
  long-open [golang/go#56157](https://github.com/golang/go/issues/56157), which asked for the
  same thing in `govulncheck` itself. An advisory whose OSV record has no published date is
  never deferred.
- **New `-ignore-modules` flag** leaves the named modules at their current versions,
  repeatable and comma-separated. Each skipped module gets a `note:` line naming the version
  the fix would have been; `stdlib` in the list skips the toolchain bump. Affected advisories
  stay reported, so an ignored module still holds the exit status at 1.
- The "no change made" message now names every flag that excluded the fixes, including the
  two new ones.

- **Advisories that affect the main module itself are now reported.** govulncheck
  excludes the main module from its findings, so scanning a library repo whose own
  `go.mod` version sits in an advisory range (gorilla/websocket at v1.5.3 against
  GO-2026-6278) came back clean. The plan now notes each such advisory instead:
  a dependency bump cannot fix the module you are standing in, so the note says a
  release of your module is what clears it.
- **New `-scan` flag** chooses the built-in scanner's level: `symbol` (the default,
  as before), `package` or `module`. Lower levels use less memory and find less:
  a package or module scan reports no call paths, so `-all` is needed to fix what
  they find. This is the workaround the corpus scripts hacked around with an
  external wrapper; now it is a flag.
- **A scan that cannot load the root package retries once.** Library modules whose
  root directory has no Go files (`golang.org/x/mod`, `x/crypto`, `google/uuid` and
  more) failed with `no Go files in <dir>` when the scan was pointed at a single
  package. The retry runs with `./...`, or with a package-level scan when the first
  attempt was `-scan module` (a module-level scan accepts no patterns at all).
  The retry prints a note so the downgrade is visible.
- **Clearer errors for two common failures.** A module whose `go` directive needs a
  newer toolchain than the one running the scanner (a go.mod requiring `go >= 1.27.0`
  while scanning with go1.26.0) now comes back as one actionable line naming
  `GOTOOLCHAIN`, instead of a page of `cannot range over ... requires go1.23 or later`
  pointing at standard library files. A `-govulncheck` wrapper that drops its
  arguments is told to pass them through with `"$@"`. And `go.mod has no go
  directive` now says what to add and why.

## v0.3.3 — 2026-12-02

- **Release archives now ship with an SPDX SBOM.** Each archive gets an
  `<archive>.sbom.json` next to it, generated by syft and listing govulnmin,
  the embedded scanner's dependencies and the Go toolchain version. The SBOMs
  are listed in `checksums.txt` (so the cosign signature covers them) and are
  included in the build provenance attestation. See "Verifying a release".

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
