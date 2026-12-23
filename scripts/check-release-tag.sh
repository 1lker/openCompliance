#!/usr/bin/env bash
# Refuses a release tag unless it is annotated and points at a commit of main whose signature GitHub
# verified (squash merges on github.com are signed by GitHub). A signed tag is welcome but not required.
# Only repository admins can create v* tags (release-tags ruleset). The release and image workflows run it.
#
#   GH_TOKEN=... scripts/check-release-tag.sh OWNER/REPOSITORY vX.Y.Z
#
# Prints which moving image tags this release may take, as GitHub step outputs: latest=true for the
# newest release of all, line=true for the newest of its X.Y. A fix for an older line, or a second run
# for an older tag, then never moves servers back.
set -euo pipefail
repo=${1:?usage: scripts/check-release-tag.sh OWNER/REPOSITORY TAG}
tag=${2:?usage: scripts/check-release-tag.sh OWNER/REPOSITORY TAG}
refuse() { printf '::error::%s\n' "$*" >&2; exit 1; }

ref="$(gh api "repos/$repo/git/ref/tags/$tag")"
[ "$(jq -r '.object.type' <<<"$ref")" = tag ] \
    || refuse "$tag is a lightweight tag. Create it with 'git tag -a $tag -m \"$tag\"'."
commit="$(gh api "repos/$repo/git/tags/$(jq -r '.object.sha' <<<"$ref")" --jq '.object.sha')"
[ "$(gh api "repos/$repo/commits/$commit" --jq '.commit.verification.verified')" = true ] \
    || refuse "$tag points at $commit, whose signature GitHub could not verify."
status="$(gh api "repos/$repo/compare/main...$commit" --jq '.status')"
case "$status" in
    identical | behind) ;;
    *) refuse "$tag points at $commit, which is not on main." ;;
esac

# matching-refs answers every tag that starts with v at once; a pre-release never takes a moving tag.
tags="$(gh api --paginate "repos/$repo/git/matching-refs/tags/v" --jq '.[].ref | sub("^refs/tags/"; "")')"
releases="$(grep -E '^v[0-9]+\.[0-9]+\.[0-9]+$' <<<"$tags" | sort -V || true)"
newest() { [ "$(tail -n 1 <<<"$1")" = "$tag" ] && echo true || echo false; }
echo "latest=$(newest "$releases")"
echo "line=$(newest "$(grep -F "${tag%.*}." <<<"$releases" || true)")"
