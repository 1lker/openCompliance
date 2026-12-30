#!/usr/bin/env bash
# Prints what the pages of three tests list for pull requests, without any token.
set -euo pipefail
base="$1"; jar="$(mktemp)"
curl -sS --noproxy 127.0.0.1 -c "$jar" -H "Origin: $base" -H 'Content-Type: application/json' "$base/api/example/session" -d '{"memberId":"example-operator"}'
for test in aws-rds-backups-enabled aws-rds-not-public aws-ec2-no-admin-ports-open; do
  curl -sS --noproxy 127.0.0.1 -b "$jar" "$base/api/test-catalog/$test" | jq -c --arg t "$test" '"PAGE \($t) state=\(.entry.state)", (.codeChecks[] | "PAGE   \(.url) \(.plan) \(.result) new=\(.isNew) \(.resources)")' -r
done
