# Changelog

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
