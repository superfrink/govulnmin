#!/usr/bin/env bash
#
# Checks the tag about to be released, before GoReleaser publishes anything.
#
# Release immutability is on, so a published tag name cannot be reused: a typo
# like v0.50.0 for v0.5.0 would stay the newest release in the version order
# forever, and the number would be spent. Everything here is cheap and needs
# only read access to the repository.
#
# Usage: check-release-tag.sh [TAG]     (defaults to $GITHUB_REF_NAME)
#
# A deliberate jump (v0.9.0 to v1.0.0, or skipping a minor) is allowed with
# ALLOW_JUMPS=1, or by putting a "Release-Jump:" line in the tagged commit.

set -euo pipefail

tag=${1:-${GITHUB_REF_NAME:-}}
fail() { printf 'release tag%s: %s\n' "${tag:+ $tag}" "$*" >&2; exit 1; }

[ -n "$tag" ] || fail "no tag given (pass it as an argument or set GITHUB_REF_NAME)"

# Strict semver: a leading v, three numbers with no leading zeros, optionally a
# pre-release. Go module versions allow +incompatible and pseudo-versions, but
# a release tag of this project is a plain release.
re='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z][0-9A-Za-z.-]*)?$'
[[ $tag =~ $re ]] || fail "not vMAJOR.MINOR.PATCH[-prerelease] (leading zeros, build metadata and extra parts are rejected)"
new_major=${BASH_REMATCH[1]} new_minor=${BASH_REMATCH[2]} new_patch=${BASH_REMATCH[3]}

git rev-parse -q --verify "refs/tags/$tag" >/dev/null || fail "no such tag"
commit=$(git rev-list -n1 "$tag")

# A tag on a side branch or on a local-only commit publishes code that never
# went through main.
main=origin/main
git rev-parse -q --verify "$main" >/dev/null || main=main
git merge-base --is-ancestor "$commit" "$main" ||
	fail "points at $commit, which is not on ${main#origin/}"
if [ -n "${GITHUB_SHA:-}" ] && [ "$commit" != "$GITHUB_SHA" ]; then
	fail "points at $commit, but the workflow is running on $GITHUB_SHA"
fi

# The highest tag that is not this one. Version order, not lexical order, so
# v0.10.0 sorts above v0.9.0.
prev=$(git tag --list 'v[0-9]*' --sort=-version:refname --format='%(refname:short)' |
	grep -vx -- "$tag" | head -n1 || true)

if [ -n "$prev" ]; then
	[[ $prev =~ $re ]] || fail "cannot compare with earlier tag $prev"
	prev_major=${BASH_REMATCH[1]} prev_minor=${BASH_REMATCH[2]} prev_patch=${BASH_REMATCH[3]}

	# Not a comparison of pre-releases: a release of the version above the
	# highest tag is the normal case, and a pre-release of a fresh version
	# still has to sort above the highest existing tag to be worth publishing.
	if [ "$new_major" -lt "$prev_major" ] ||
		{ [ "$new_major" -eq "$prev_major" ] && [ "$new_minor" -lt "$prev_minor" ]; } ||
		{ [ "$new_major" -eq "$prev_major" ] && [ "$new_minor" -eq "$prev_minor" ] && [ "$new_patch" -le "$prev_patch" ]; }; then
		fail "does not sort above the highest existing tag $prev"
	fi

	jump=""
	if [ "$new_major" -gt "$prev_major" ]; then
		jump="major version goes from $prev to $tag"
	elif [ "$new_minor" -gt $((prev_minor + 1)) ]; then
		jump="minor version jumps from $prev_minor to $new_minor (a mistyped v$new_major.$((prev_minor + 1)).0?)"
	elif [ "$new_minor" -gt "$prev_minor" ] && [ "$new_patch" -ne 0 ]; then
		jump="a minor bump starts at .0 (v$new_major.$new_minor.0, not v$new_major.$new_minor.$new_patch)"
	elif [ "$new_minor" -eq "$prev_minor" ] && [ "$new_patch" -gt $((prev_patch + 1)) ]; then
		jump="patch version jumps from $prev_patch to $new_patch (a mistyped v$new_major.$new_minor.$((prev_patch + 1))?)"
	fi

	if [ -n "$jump" ] && [ "${ALLOW_JUMPS:-}" != 1 ] &&
		! git log -1 --format=%B "$commit" | grep -qi '^release-jump:'; then
		fail "$jump, which looks like a mistake; rerun with ALLOW_JUMPS=1, or put a \"Release-Jump: <reason>\" line in the commit message"
	fi
fi

printf 'release tag %s: ok%s\n' "$tag" "${prev:+, above $prev}"
