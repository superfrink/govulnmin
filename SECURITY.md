# Security policy

## Reporting a problem

Most reports are better as a [regular issue](https://github.com/superfrink/govulnmin/issues):
a wrong bump, a module it fails to see, a fix that does not build. An issue is
where the discussion belongs anyway, and it is public, which is the point.

If it genuinely should not be public yet -- govulnmin writing a module version
it should not, an option that makes it modify a file it should not touch, or
anything that could be turned on someone else's machine -- mail
[chad.clark@gmail.com](mailto:chad.clark@gmail.com) instead, and say so in the
subject line.

## What is in scope

The tool: its flags, its parsing of `go.mod` and of `govulncheck` output, and
what it writes.

Out of scope: advisories in Go itself or in a dependency. Those belong upstream
at [vuln.go.dev](https://vuln.go.dev) and the Go issue tracker; the useful
report to *this* project is that govulnmin did not notice one.

## What you can rely on

Nothing time-boxed. Advisories that affect govulnmin itself are usually fixed
in the next commit after they are noticed, because the weekly scan runs the tool
against its own module and goes red when it finds something.
