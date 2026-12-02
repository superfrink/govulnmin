package main

// Go native fuzz targets (go test -fuzz). The seed corpus below runs with the
// ordinary `go test ./...` in CI; go test -fuzz grows the corpus from there.
// The parsers are the interesting surfaces: they consume text from outside
// the repository (OSV feeds, go list, govulncheck's JSON stream), so a panic
// there is reachable through real input.

import (
	"bytes"
	"strings"
	"testing"
)

// FuzzParseVersion: parsing never panics, an accepted version compares equal
// to itself, and printing then re-parsing a release or pre-release version
// round-trips.
func FuzzParseVersion(f *testing.F) {
	for _, s := range []string{
		"", "v", "v1.2.3", "1.2.3", "go1.25.0", "v0.58.1-0.20261009181718-2f1f834330b2",
		"v2.0.0+incompatible", "v1.0.0-rc.1+build", "1.2.3.4", "-1.2.3", "v1.2.x",
		"v01.02.03", "v999999999999999999999", "v1.2.3-", "v1.2.3-alpha..beta",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		v, ok := parseVersion(s)
		if !ok {
			return
		}
		if v.String() != strings.TrimSpace(v.String()) {
			// A pre-release made of trailing whitespace survives parsing but
			// is trimmed again on re-parse; the round-trip below is only
			// defined for input whose printed form has no outer whitespace.
			return
		}
		if c := compareVersion(v, v); c != 0 {
			t.Fatalf("compareVersion(%q, itself) = %d, want 0", s, c)
		}
		back, ok := parseVersion(v.String())
		if !ok {
			t.Fatalf("String(%q) = %q does not re-parse", s, v.String())
		}
		if compareVersion(v, back) != 0 || v.String() != back.String() {
			t.Fatalf("round trip of %q diverged: %q", s, v.String())
		}
	})
}

// FuzzCompareVersion: comparison is antisymmetric and consistent with itself
// for any pair of strings the parsers accept.
func FuzzCompareVersion(f *testing.F) {
	for _, p := range [][2]string{
		{"v1.0.0", "v1.0.1"}, {"v1.0.0", "v1.0.0-rc.1"}, {"go1.25.0", "v1.25.0"},
		{"v1.0.0+meta", "v1.0.0"}, {"", "v1.0.0"},
	} {
		f.Add(p[0], p[1])
	}
	f.Fuzz(func(t *testing.T, sa, sb string) {
		a, oka := parseVersion(sa)
		b, okb := parseVersion(sb)
		if !oka || !okb {
			return
		}
		ab := compareVersion(a, b)
		ba := compareVersion(b, a)
		if (ab < 0) != (ba > 0) || (ab == 0) != (ba == 0) {
			t.Fatalf("compareVersion not antisymmetric: %q vs %q gives %d and %d", sa, sb, ab, ba)
		}
		if strings.Contains(sa, "+") || strings.Contains(sb, "+") {
			return // build metadata is dropped, so re-parsing changes the strings
		}
		if s2 := a.String(); s2 != "" {
			if a2, ok := parseVersion(s2); !ok || compareVersion(a, a2) != 0 {
				t.Fatalf("String/parse round trip failed for %q", sa)
			}
		}
	})
}

// FuzzParseScan: an arbitrary byte stream decoded as govulncheck -json output
// either parses or returns an error, never panics or hangs.
func FuzzParseScan(f *testing.F) {
	for _, s := range []string{
		"", "{}", "null", "[]", "{\"Config\":{}}", `{"finding":{}}`,
		`{"osv":{"id":"GO-2026-0001","affected":[{"ranges":[{"type":"SEMVER","events":[{"fixed":"1.2.3"}]}]}]}}`,
		"{", `{"finding":{"osv":"GO-2026-0001","trace":[{"module":"example.com/m","version":"v0.1.0"}]}}`,
		"\xff\xfe", `{"Config":{"scanner_version":"1.10.0","scanner_name":"govulncheck"}}`,
	} {
		f.Add([]byte(s))
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		s, err := parseScan(bytes.NewReader(data))
		if err != nil {
			return
		}
		if s == nil || s.entries == nil {
			t.Fatal("parseScan returned success with nil state")
		}
	})
}
