#!/usr/bin/env bash
# Finds the image the image workflow already built from main for the code of a release commit, so the
# release does not compile the same code again.
#
#   GH_TOKEN=... scripts/find-main-image.sh IMAGE OWNER/REPOSITORY COMMIT
#
# Starts at the commit and goes back only over commits that changed nothing but the files below. The
# Dockerfile copies none of them but the changelog, which the release copies in again. An image counts only when its provenance says that the image
# workflow built it on main, on a GitHub runner, from exactly that commit. Prints digest=sha256:... as
# a GitHub step output, or digest= when there is no such image: the release then builds its own.
set -euo pipefail
image=${1:?usage: scripts/find-main-image.sh IMAGE OWNER/REPOSITORY COMMIT}
repo=${2:?usage: scripts/find-main-image.sh IMAGE OWNER/REPOSITORY COMMIT}
start=${3:?usage: scripts/find-main-image.sh IMAGE OWNER/REPOSITORY COMMIT}

# The same files as paths-ignore in .github/workflows/image.yml.
not_in_image='^(website/|docs/|(CHANGELOG|README|ROADMAP)\.md$)'

digest=""
for commit in $(git rev-list --first-parent "$start"); do
    # The main image of a commit is tagged with the first 7 characters of its hash.
    # An image's digest is the hash of its manifest.
    if found="$(docker buildx imagetools inspect --raw "$image:sha-${commit:0:7}" 2>/dev/null | sha256sum)"; then
        found="sha256:${found%% *}"
        if gh attestation verify "oci://$image@$found" --repo "$repo" \
            --cert-identity "https://github.com/$repo/.github/workflows/image.yml@refs/heads/main" \
            --source-ref refs/heads/main --source-digest "$commit" --deny-self-hosted-runners >&2; then
            digest=$found
            echo "Using $image@$digest, built from $commit." >&2
        else
            echo "::warning::The provenance of $image@$found does not check out, so the release builds its own image." >&2
        fi
        break
    fi
    # The oldest commit of a shallow checkout has no parent to compare with.
    git rev-parse --quiet --verify "$commit^" >/dev/null || break
    # Not grep -q: it stops reading early, git then fails, and pipefail would hide the match.
    changed="$(git diff --no-renames --name-only "$commit^" "$commit")"
    ! grep -Ev "$not_in_image" <<<"$changed" >/dev/null || break
done
[ -n "$digest" ] || echo "No image of main holds this code." >&2
echo "digest=$digest"
