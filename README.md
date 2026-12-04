# govulnmin

[![ci](https://github.com/superfrink/govulnmin/actions/workflows/ci.yml/badge.svg)](https://github.com/superfrink/govulnmin/actions/workflows/ci.yml)
[![vulncheck](https://github.com/superfrink/govulnmin/actions/workflows/vulncheck.yml/badge.svg)](https://github.com/superfrink/govulnmin/actions/workflows/vulncheck.yml)
[![CodeQL](https://github.com/superfrink/govulnmin/actions/workflows/codeql.yml/badge.svg)](https://github.com/superfrink/govulnmin/actions/workflows/codeql.yml)
[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/superfrink/govulnmin/badge)](https://scorecard.dev/viewer/?uri=github.com/superfrink/govulnmin)

Fixes Go vulnerabilities with the smallest version bump that clears them, then runs `go build` and `go test` to check the result.

`govulncheck` tells you what is vulnerable. Most of the time the answer is a version bump, and most of the time you want the *smallest* one: the lowest release that contains the fix, not the latest release of everything. govulnmin works that out and applies it.

## Contents

- [What it does](#what-it-does)
- [Install](#install)
- [Use](#use)
- [Exit status](#exit-status)
- [When the build or the tests fail](#when-the-build-or-the-tests-fail)
- [Verifying a release](#verifying-a-release)
- [What "smallest" means](#what-smallest-means)
- [Library or application](#library-or-application)
- [Run it on a branch](#run-it-on-a-branch)
- [Run it on a schedule, read-only](#run-it-on-a-schedule-read-only)
- [Limitations](#limitations)
- [Build and test](#build-and-test)
- [Releasing](#releasing)
- [License](#license)

## What it does

1. Runs `govulncheck`, compiled in, over the packages you name (default `./...`) and reads its JSON output.
2. Works out the lowest fixed version for each affected module, and for standard library findings the lowest fixed Go release. Versions are read from the advisory's own ranges, not from govulncheck's `fixed_version` field, which reports the fix in the *latest* range and can be several releases too high.
   Advisories whose affected module is the main module itself are noted, not planned: a dependency bump
   cannot fix the module you are standing in, so the note names the advisory and says a release of your
   module is what clears it.
3. Makes the plan coherent before touching anything: a planned version's own `go.mod` can require another planned module higher, and `go get` pins every module it is named at once, so a set the module graph would not choose is rejected outright. Each version is read from the module cache and the plan is raised to what the graph needs, with the reason printed next to it.
4. Bumps the toolchain first with `go mod edit -toolchain`, then runs one `go get` for the modules and `go mod tidy`.
5. Runs `go build` and `go test` over the same packages.
6. Scans again. Anything that survives is listed, and the exit status is 1.

With `-n` it stops after step 3: it prints the plan, changes nothing, and exits 1 if the plan is not empty. So a plain `govulnmin -n` is a vulnerability check you can put in CI. A dry run reads the `go.mod` of each planned version to work out step 3, so it may download those modules' metadata even though it writes nothing.

## Install

```
go install github.com/superfrink/govulnmin@latest
```

For CI, pin a version instead of floating:

```
go install github.com/superfrink/govulnmin@v0.4.2
```

Or take a binary from [releases](https://github.com/superfrink/govulnmin/releases).

It needs Go 1.26 or newer on `PATH` to load packages, and nothing else: the `govulncheck` scanner is compiled into the binary. There is no separate tool to install, no `go run` and no download at scan time, and the scanner version is fixed by `go.mod` rather than floating on `@latest`, so two runs on the same source scan with the same code. The released binary is about 10 MB as a result, against 2.8 MB before the scanner was built in (14 MB built from source, which keeps the symbols the release strips).

Only the vulnerability database comes over the network: the scan fetches it from `https://vuln.go.dev`, which is the same thing `govulncheck` does. `GOVULNDB` is honoured, so a scan in a closed network can point at a `file://` copy of the database instead.

The embedded scanner writes no telemetry. The `govulncheck` binary starts Go's counters at startup; govulnmin does not, and a counter that was never opened is a no-op, so a scan leaves nothing in `~/.config/go/telemetry`. The `golang.org/x/telemetry` dependency is still linked in, because the scanner library imports it.

## Use

```
govulnmin            # fix this module
govulnmin -n         # dry run: show the plan, change nothing, exit 1 if there is work
govulnmin ./cmd/...  # limit the scan
govulnmin -scan package  # cheaper scan, no call paths
```

Typical output:

```
$ govulnmin -n -all
scanning github.com/you/thing with go1.25.0
scanner: govulnmin@v0.3.0
66 advisory(s), 3 with a call path

  toolchain  go1.25.0 -> go1.26.11  (GO-2025-3955, GO-2025-4006, GO-2025-4007 and 58 more)
             no fix exists for Go 1.25; the lowest fixed release is go1.26.11
  golang.org/x/text  v0.3.0 -> v0.41.0  (GO-2020-0015, GO-2021-0113, GO-2022-1059 and 2 more)

dry run: no changes made, 2 change(s) needed
```

Flags:

| flag | meaning |
| --- | --- |
| `-n` | dry run: print the plan, change nothing, exit 1 if there is something to fix |
| `-all` | also fix findings without a call path; the default matches `govulncheck` and only fixes findings it can trace to a call |
| `-no-modules` | leave module versions alone |
| `-no-toolchain` | leave the go and toolchain directives alone |
| `-grace-days n` | do not fix advisories published within the last n days: too young to trust, and an advisory is occasionally retracted hours after publication. The advisory is still reported (with a `note:` line) and the exit status is still 1, so grace is a courtesy, not a hole — the same idea as `govulnselfcheck`'s grace period and [golang/go#56157](https://github.com/golang/go/issues/56157). An advisory with no published date is never deferred |
| `-ignore-modules m1,m2` | leave these modules at their current versions; repeatable. The advisory stays reported with a `note:` line naming the version the fix would have been. `stdlib` in the list skips the toolchain bump |
| `-dir` | module directory (default `.`) |
| `-scan` | scan level for the built-in scanner: `symbol` (default), `package` or `module`. Lower levels use less memory and find less: a package or module scan reports no call paths, so `-all` is needed to fix what they find. A scan that cannot load the root package (library modules whose root directory has no Go files, like `golang.org/x/mod`) retries once automatically: with `./...`, or with a package-level scan when `-scan module` |
| `-govulncheck` | run this `govulncheck` binary instead of the built-in scanner |
| `-v` | echo each command |

## Exit status

| code | meaning |
| --- | --- |
| `0` | nothing to do, or the fixes were applied and the rescan came back clean |
| `1` | advisories remain: a dry run with work to do, an advisory with no applicable fix, every fix excluded by `-no-modules`, `-no-toolchain`, `-grace-days` or `-ignore-modules`, or a finding that survived the fix |
| `2` | error: bad flags, a failed scan, a failed `go get` or `go mod tidy`, or a failed build or test |

Exit 2 is a tool-level error, so it never means "nothing happened". A failed build or test leaves the tree modified; see below.

When the plan comes out empty, the message says which kind of empty it is. `no fix available: no released version clears these advisories` means the fix is in nobody's hands yet. `no change made: -no-modules excluded every fix the scan found` means a flag you passed took the fixes away, and names all of them. Both exit 1, because either way the build is still affected.

## When the build or the tests fail

Nothing is reverted. A failure stops there, exits 2, and leaves the tree exactly as govulnmin left it — bumps in go.mod and go.sum included — for you to look at:

```
$ govulnmin
scanning example.com/fx with go1.25.0
scanner: govulnmin@v0.3.0
1 advisory(s), 1 with a call path

  golang.org/x/text  v0.3.0 -> v0.3.7  (GO-2021-0113)
$ go get golang.org/x/text@v0.3.7
go: upgraded golang.org/x/text v0.3.0 => v0.3.7
$ go mod tidy
$ go build ./...
./fx.go:3:24: cannot use "boom" (untyped string constant) as int value
govulnmin: exit status 1

the version bumps are still in go.mod; check the diff with "git diff go.mod go.sum"
```

```
git diff go.mod go.sum      # what changed
git restore go.mod go.sum   # put it back
```

What the diff contains is decided by `go get` and `go mod tidy`, not just by the plan. go.sum is rewritten; tidy can add indirect requirements or drop a require line that nothing imports any more; if only the toolchain was bumped, that directive is all that moves. If `go get` itself fails, the toolchain bump that ran before it is still in go.mod.

Two consequences worth knowing:

- govulnmin starts from the tree in front of it, not from HEAD. A dirty go.mod after a failure changes the next run's starting point, so restore it before trying again.
- A failed build or test does not mean the bump was wrong. It means the new version did not compile or did not pass. Read the error before reaching for `git restore`.

## Verifying a release

Releases are signed and attested. No account and no key needed to check them:

```
# 1. Check the signature on the checksum list.
cosign verify-blob \
  --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/superfrink/govulnmin/.github/workflows/release.yml@refs/tags/v.+$' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt

# 2. Check your download against the signed list.
sha256sum -c --ignore-missing checksums.txt

# 3. Check which commit and workflow run built the file.
gh attestation verify govulnmin_0.4.1_linux_amd64.tar.gz --repo superfrink/govulnmin
```

Every archive ships with an SPDX bill of materials next to it (`<archive>.sbom.json`), listing govulnmin itself, the embedded scanner's dependencies, and the Go toolchain version it was built with. The SBOMs are listed in `checksums.txt`, so the signature in step 1 covers them too, and the provenance check in step 3 works on them the same way:

Signing is keyless: cosign takes a short-lived certificate from Fulcio, issued to the workflow itself, and records the signing in the Rekor transparency log. That certificate cannot be produced by anything but a run of `.github/workflows/release.yml` in this repository on a `v*` tag, which is what ties the signature to the code: the attestation pins the commit SHA, `go version -m govulnmin` prints the same revision embedded in the binary, and the build is reproducible (`-trimpath`, commit timestamps), so a tag can be rebuilt and the hashes compared.

Releases are immutable once published: GitHub freezes the tag and every asset, so the checksums in the signed list stay the checksums of the files everyone gets. Nobody, this repository included, can replace an asset after the fact. A release that turns out to be wrong is deleted and retracted in `go.mod` rather than re-uploaded, and the fix ships as the next version.

## What "smallest" means

An advisory can list several fix ranges, one per release branch:

```json
{"introduced": "0"},      {"fixed": "1.26.11"},
{"introduced": "1.27.0"}, {"fixed": "1.27.4"}
```

Only the range that contains your current version counts, so a build on Go 1.25 gets 1.26.11, not 1.27.4. The same applies to modules: x/text 0.3.0 gets the lowest release that clears *every* advisory for x/text, which can still be a big jump if several old advisories share one fix.

### Smallest coherent set, not smallest per module

Minimal per module is not always a set `go get` will accept. Every module named on a `go get` command line is pinned to the version given there, so a version that another planned version requires higher is not a smaller fix, it is a refusal that changes nothing:

```
$ go get golang.org/x/net@v0.62.0 golang.org/x/sys@v0.44.0
 go: golang.org/x/net@v0.62.0 requires golang.org/x/sys@v0.49.0, not golang.org/x/sys@v0.44.0
```

So govulnmin reads each planned version's `go.mod` and raises whatever it requires, until nothing moves. The plan then shows the version that will actually be applied, and says why it is above the advisory minimum:

```
  golang.org/x/net   v0.48.0 -> v0.62.0  (GO-2026-4918, GO-2026-5025, GO-2026-5026 and 12 more)
  golang.org/x/sys   v0.39.0 -> v0.49.0  (GO-2026-5024)
                    raised from v0.44.0: required by golang.org/x/net v0.62.0
  golang.org/x/text  v0.32.0 -> v0.43.0  (GO-2026-5970, GO-2026-6629)
                    raised from v0.41.0: required by golang.org/x/net v0.62.0
```

A version never goes below its advisory minimum, and a requirement at or under it changes nothing. Only planned modules are considered: anything else is left to MVS, since `go get` is not pinning it.

A planned version can also carry a `go` directive above this module's. `go get` raises the `go` directive to take it — which fails when `GOTOOLCHAIN` pins an older toolchain — so that case is printed as a note.

If a planned version's `go.mod` cannot be read (an empty cache and `GOPROXY=off`, say), the plan is left as it was and a note says the check did not happen; `go get` then reports the conflict in its own words.

Two cases are reported instead of applied:

- **A new major version.** If the only fix is v3 of a module you use at v1, that is a code change and a module path change, not a bump. govulnmin skips it and says so. That covers every jump to v2 or later: from v2 on the major is part of the module path, so the old path cannot reach the new release at all. v0 and v1 are the exception — they share one module path, so `go get` would take a fix in v1.0.0 — but a major jump can change the API, so govulnmin still leaves it to you and names the `go get` to run.
- **No fix.** Some advisories have no fixed release yet. They are listed, not applied, and the exit status is 1: the module is still vulnerable.

## Library or application

For an application, bumping the toolchain is what you want. For a library, `go mod edit -toolchain=...` pins the patch release your consumers will use, which is usually fine but is a decision you should make consciously: `-no-toolchain` turns it off, and the plan still tells you which Go release you need.

## Run it on a branch

govulnmin edits go.mod and go.sum in place, and does not roll them back when a build or test fails. Start from a clean tree:

```
git switch -c vuln-fix
govulnmin -n
govulnmin
git diff go.mod go.sum
```

If the build or the tests fail, the diff is there to read, and `git restore go.mod go.sum` discards it.

## Run it on a schedule, read-only

`docs/example-scheduled.yml` is a workflow you can drop into any Go repo: it runs `govulnmin -n` on a weekly cron and needs nothing but `contents: read`, because a dry run changes nothing. A finding turns the job red. Fix it one of two ways: run govulnmin locally and merge the result, or grant the workflow write access and let it do the bump. Either way the workflow is the same; with write access the permissions block becomes `contents: write` and the run drops the `-n`.

Scheduled jobs should not float: the example pins govulnmin to a released version, so the same code always produces the same plan.

## Limitations

### It only knows about go.mod

govulnmin fixes the module in `-dir`: the `go`, `toolchain` and `require` lines, and go.sum. A Go version is usually pinned in several more places, and it touches none of them:

- `FROM golang:1.21` in a Dockerfile, and any `--build-arg GO_VERSION=`
- `go-version:` in CI workflows, and the go versions in a test matrix
- `.tool-versions`, `mise.toml`, `asdf`, `goenv`, a Makefile default, a devcontainer image
- `golang:` image tags in docker-compose or Helm values

Bumping the toolchain for a Dockerfile means editing the Dockerfile by hand after govulnmin tells you which release you need.

Also not covered:

- **Nested modules and workspaces.** One module per run, the one in `-dir`. Sibling modules listed in a `go.work` are left alone; run it once per module.
- **`vendor/`.** govulnmin runs `go get` and `go mod tidy`, never `go mod vendor`. In a vendored repo the build after a bump fails with `inconsistent vendoring`; run `go mod vendor` and commit the result.
- **`replace` directives.** govulnmin reads the *replacement's* version, since the replacement is what gets compiled. A replaced module is reported, never bumped: bumping the require line would not change what is built, so the note names the replacement and you edit the directive by hand.
- **Code changes.** govulnmin moves versions. If an advisory needs a new major version, an API change, or work in your own code, it reports it and stops.
- **A fix can land inside another advisory.** The plan is minimal, so a bump stops at the first release that clears the advisories the scan reported — which can be a release a newer advisory does not clear. The rescan catches it, lists it and exits 1; run govulnmin again to take the next bump. Nothing is applied twice in one run.
- **One build configuration.** `go build ./...` and `go test ./...` run on the host platform, with no build tags, so platform-specific files and tag-gated code are not compiled. A bump can still break them.
- **A toolchain newer than the one on `PATH`.** The scanner asks the `go` first on `PATH` which standard library version it is looking at, while loading packages honours `GOTOOLCHAIN`. When those differ — `GOTOOLCHAIN=go1.26.11` pinned while `PATH` holds an older `go` — the two disagree and loading fails with `cannot range over ... requires go1.23 or later`, pointing at standard library files. This is an upstream x/tools limitation; put the toolchain named by `GOTOOLCHAIN` first on `PATH` for the run, or drop the `GOTOOLCHAIN` pin.

### Versions have to be semver

Go module versions are always semver, a pseudo-version (`v0.0.0-20200101120000-abcdef123456`) or `vX.Y.Z+incompatible`, and govulnmin parses all three. Build metadata is ignored, a pre-release sorts below its release, and `gopkg.in`'s `.vN` and module paths ending in `/vN` are recognised as majors.

Anything else is not understood. If an advisory's `fixed` value will not parse as a version, that advisory is skipped with a note and the exit status stays 1, so nothing is silently dropped. One soft spot: a pseudo-version is compared as the pre-release of its base version, which orders it correctly against tagged releases but can be slightly off when two pseudo-versions are compared to each other. This is rare, since advisories list tagged fixes.

### It is only as complete as govulncheck

Findings come from `govulncheck`'s symbol-level analysis, run in-process from the copy of `golang.org/x/vuln` pinned in this module's `go.mod`. By default govulnmin matches govulncheck and fixes only findings with a call path into vulnerable code; `-all` widens it to every advisory, including ones where the vulnerable module is in the build graph but nothing calls it — fixing those still matters for supply-chain scanners, and a bump is usually cheap. Calls that only happen through reflection, `unsafe`, plugins or generated wrappers can be missed, so a clean exit means govulncheck is clean, not that the program is safe. (The default changed in v0.1.0; the details are in the changelog.)

Because the scanner is a library dependency rather than a binary on `PATH`, its version is the one compiled into the govulnmin you are running: it moves when you upgrade govulnmin, or build it from source against a newer `golang.org/x/vuln`, and it cannot move in between. If you need a scanner other than the built-in one, `-govulncheck /path/to/govulncheck` runs that binary instead, with the same JSON parsing and the same plan.

## Build and test

```
go test ./...            # unit tests, plus end-to-end runs against a fake govulncheck
go vet ./...
gofmt -l .
```

The end-to-end tests run the tool for real, not only in dry-run mode: a
`go get`, `go mod tidy`, `go build`, `go test` and a second scan. They need
modules to download, so they serve them from a `file://` module proxy built in
a temporary directory and set `GOPROXY` at the proxy and `GOSUMDB=off`. The
suite therefore passes with no network, and the bump it applies is a real one.
`go test -short ./...` skips the test that runs the built-in scanner itself.

CI runs those on Go 1.26 and stable, cross-compiles linux/darwin/windows on amd64 and arm64, and validates `.goreleaser.yaml`. Pushing a `v*` tag builds the release binaries on a pinned Go patch, generates an SPDX SBOM per archive with syft, signs `checksums.txt` with cosign and attests the provenance of every upload.

The workflows pin each action to a commit SHA (the tag is in the comment), and pin `goreleaser` and cosign to exact versions: those run before anything is verified, so what they do should not change without a commit. The scanner needs no pin of its own any more — it is a dependency in `go.mod`, so the version that scans is the version in the lockfile, and the `vulncheck` workflow runs `go run golang.org/x/vuln/cmd/govulncheck` at exactly that version to confirm the two agree.

## Releasing

Pushing a `v*` tag runs `.github/workflows/release.yml`. Its first step,
`.github/scripts/check-release-tag.sh`, fails the run before anything is built
if the tag:

- is not strict semver — `v1.2.3`, optionally with a `-rc1` suffix;
- points at a commit that is not on `main` (a side branch, or a commit that
  only exists locally);
- does not sort above the highest existing tag;
- jumps the version — a new major, a skipped minor or patch, or a minor bump
  that does not start at `.0`. `v0.50.0` when the last release was `v0.4.0` is
  almost always a mistyped `v0.5.0`.

A deliberate jump passes with `ALLOW_JUMPS=1` or a `Release-Jump: <reason>` line
in the tagged commit, so the reason ends up recorded with the tag. The script
reads tags and history and nothing else, so it runs under the workflow's
read-only default.

The check exists because releases are immutable: a published tag name cannot be
reused, even after the release is deleted, so a typo is permanent in the tag
order. Catching it before the build costs nothing; catching it afterwards costs
a version number.

## License

BSD 3-Clause. See [LICENSE](LICENSE).
