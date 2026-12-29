#!/usr/bin/env bash
# Runs `oc check plan` in a job, after action.yml.
set -euo pipefail

REPO=1lker/openCompliance

fail() {
  echo "::error title=Infrastructure code check::$1"
  exit 2
}

# A switch that is neither on nor off would loosen the check unnoticed.
for switch in "only-new=$INPUT_ONLY_NEW" "strict=$INPUT_STRICT"; do
  case "${switch#*=}" in
    true | false) ;;
    *) fail "The input ${switch%%=*} must be true or false." ;;
  esac
done

# Without its token the check would leave out the limit of the workspace unnoticed.
if [[ -n "$INPUT_REPORT" && -z "$INPUT_SERVER" ]]; then
  echo "The input server is empty, so no result is sent."
fi
if [[ -n "$INPUT_SERVER" && -z "$INPUT_TOKEN" ]]; then
  fail "The input server is set and token is empty. A pull request from a fork gets no secrets: leave server empty there."
fi
# Nothing but oc needs it, and oc only at the end.
token="$INPUT_TOKEN"
unset INPUT_TOKEN

# A job that names a commit instead of a tag gets only an oc that was built from this commit.
# `built` holds the commit in each signature, which is checked by now.
same_commit() {
  local version="$1" built="$2" named tag
  named="$(tr '[:upper:]' '[:lower:]' <<< "$ACTION_REF")"
  if [[ -z "$named" ]]; then
    echo "GitHub did not say by which name this Action was called, so oc was not compared with a commit."
  elif [[ "$named" =~ ^[0-9a-f]{40}$ ]] && ! grep -qxF "$named" <<< "$built"; then
    built="$(head -n 1 <<< "$built")"
    [[ "$built" =~ ^[0-9a-f]{40}$ ]] || fail "The signature of oc $version names no commit, so it was not run."
    # An annotated tag has a hash of its own, which git ls-remote shows first.
    tag="$(gh api "repos/$REPO/git/ref/tags/v$version" --jq .object.sha 2> /dev/null)" || tag=""
    [[ "$named" != "$tag" ]] || fail "This Action is named by $named, which is the hash of the tag v$version itself and not of its commit. Use the commit: $built."
    fail "This Action is named by commit $named, which is not release $version. Use the commit of tag v$version: $built."
  fi
}

# The release this Action belongs to: the newest one in the changelog beside it.
download() {
  local version os arch name folder built
  version="$(sed -nE 's/^## ([0-9]+\.[0-9]+\.[0-9]+).*/\1/p' "$GITHUB_ACTION_PATH/../../CHANGELOG.md" | head -n 1)"
  [[ -n "$version" ]] || fail "The version of this Action is not known."
  case "$RUNNER_OS" in
    Linux) os=linux ;;
    macOS) os=macos ;;
    *) fail "There is no oc command for $RUNNER_OS. Run this job on Linux or macOS." ;;
  esac
  case "$RUNNER_ARCH" in
    X64) arch=x86_64 ;;
    ARM64) arch=aarch64 ;;
    *) fail "There is no oc command for $RUNNER_ARCH." ;;
  esac
  command -v gh > /dev/null || fail "This runner has no gh command, which checks the signature. Install it, or name an oc command with the input oc."
  name="open-compliance-cli-$version-$os-$arch.tar.gz"
  folder="$(mktemp -d "$RUNNER_TEMP/oc.XXXXXX")"
  gh release download "v$version" --repo "$REPO" --pattern "$name" --dir "$folder" >&2 \
    || fail "oc $version cannot be downloaded."
  # Only the release workflow of this tag can have signed it.
  built="$(gh attestation verify "$folder/$name" --repo "$REPO" \
    --cert-identity "https://github.com/$REPO/.github/workflows/release.yml@refs/tags/v$version" \
    --format json --jq '.[].verificationResult.signature.certificate.sourceRepositoryDigest')" \
    || fail "The signature of oc $version is not right, so it was not run."
  same_commit "$version" "$built"
  tar -xzf "$folder/$name" -C "$folder" oc
  OC="$folder/oc"
}

OC="$INPUT_OC"
[[ -n "$OC" ]] || download
# Only the download needs it.
unset GH_TOKEN

sarif="$RUNNER_TEMP/open-compliance.sarif"
rm -f "$sarif"
args=(--source "$INPUT_SOURCE" --annotations --summary "$GITHUB_STEP_SUMMARY" --sarif "$sarif")
[[ "$INPUT_ONLY_NEW" != true ]] || args+=(--only-new)
[[ "$INPUT_STRICT" != true ]] || args+=(--strict)
[[ -z "$INPUT_SETTINGS" ]] || args+=(--settings "$INPUT_SETTINGS")
if [[ -n "$INPUT_SERVER" ]]; then
  args+=(--server)
  [[ -z "$INPUT_REPORT" ]] || args+=(--report "$INPUT_REPORT")
  export OPEN_COMPLIANCE_URL="$INPUT_SERVER" OPEN_COMPLIANCE_API_TOKEN="$token"
fi
read -r -d '' -a frameworks <<< "$INPUT_FRAMEWORKS" || true
for framework in ${frameworks[@]+"${frameworks[@]}"}; do args+=(--framework "$framework"); done

status=0
"$OC" check plan "$INPUT_PLAN" "${args[@]}" || status=$?
[[ ! -f "$sarif" ]] || echo "sarif=$sarif" >> "$GITHUB_OUTPUT"
case "$status" in
  0 | 1) exit "$status" ;;
  *) fail "The check did not finish. The log says why." ;;
esac
