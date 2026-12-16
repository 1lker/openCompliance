#!/usr/bin/env bash
# Prints the draft notes for the next release as Markdown: what merged to main since the last
# release tag, grouped by kind, and the migrations added since then. It changes nothing.
#
#   scripts/release-draft.sh [<ref>]        # default ref: origin/main
#   scripts/release-draft.sh --next-version # only the next version, for example v0.1.3
#
# Set RELEASE_DRAFT_MAX_BYTES to cut the notes at a line end once they pass that size (an issue
# comment holds 65,536 characters); the migrations come first, so a cut never drops them.
#
# The next version is the last release tag with its patch number raised by one. Pick another
# version by hand when the API changed in a way an operator must act on (docs/maintainers.md).
set -euo pipefail

last="$(git tag --list 'v[0-9]*.[0-9]*.[0-9]*' --sort=-v:refname | grep -v -- '-' | head -n 1 || true)"
if [ -z "$last" ]; then
  echo "No release tag found. Fetch tags first: git fetch --tags" >&2
  exit 1
fi
IFS=. read -r major minor patch <<<"${last#v}"
next="v${major}.${minor}.$((patch + 1))"

if [ "${1:-}" = "--next-version" ]; then
  echo "$next"
  exit 0
fi

ref="${1:-origin/main}"
subjects="$(git log --no-merges --format='%s' "$last..$ref")"
count="$(grep -c . <<<"$subjects" || true)"

section() {
  local title="$1" pattern="$2" lines
  lines="$(grep -E "$pattern" <<<"$subjects" || true)"
  if [ -n "$lines" ]; then
    printf '\n### %s\n\n' "$title"
    sed 's/^/- /' <<<"$lines"
  fi
}

typed='^(\[[^]]*\] )?(feat|fix|perf|docs|website|test|ci|chore|refactor|style|build)(\([^)]*\))?!?:'

notes() {
printf '## Draft notes for %s\n\n' "$next"
printf '%s changes on `main` since %s, up to %s.\n' "$count" "$last" "$(git rev-parse --short "$ref")"
if [ "$count" -eq 0 ]; then
  return 0
fi

migrations="$(git diff --name-only --diff-filter=A "$last" "$ref" -- apps/api/migrations | sed 's|.*/||' | sort)"
printf '\n### Migrations\n\n'
if [ -z "$migrations" ]; then
  printf 'None.\n'
else
  printf '%s new, to list in the upgrade notes of `CHANGELOG.md`:\n\n' "$(grep -c . <<<"$migrations")"
  sed 's/^/- `/; s/$/`/' <<<"$migrations"
fi

section "Features" '^(\[[^]]*\] )?feat(\([^)]*\))?!?:'
section "Fixes" '^(\[[^]]*\] )?(fix|perf)(\([^)]*\))?!?:'
section "Docs and website" '^(\[[^]]*\] )?(docs|website)(\([^)]*\))?!?:'
section "Tests, CI and upkeep" '^(\[[^]]*\] )?(test|ci|chore|refactor|style|build)(\([^)]*\))?!?:'
other="$(grep -Ev "$typed" <<<"$subjects" || true)"
if [ -n "$other" ]; then
  printf '\n### Other\n\n'
  sed 's/^/- /' <<<"$other"
fi
}

# The whole text is written before any of it is cut, so no writer is left with a closed pipe.
out="$(mktemp)"
trap 'rm -f "$out"' EXIT
notes > "$out"
max="${RELEASE_DRAFT_MAX_BYTES:-0}"
if [ "$max" -gt 0 ] && [ "$(wc -c < "$out")" -gt "$max" ]; then
  LC_ALL=C awk -v max="$max" '
    cut { if ($0 ~ /^- /) more++; next }
    { size += length($0) + 1 }
    size > max { cut = 1; if ($0 ~ /^- /) more++; next }
    { print }
    END { if (cut) printf "\n%d more changes not shown. Run `scripts/release-draft.sh` for the whole list.\n", more }
  ' "$out"
else
  cat "$out"
fi
