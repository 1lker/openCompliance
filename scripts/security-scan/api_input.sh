#!/usr/bin/env bash
# Sends malformed and random input to every API operation of a throwaway approval example, signed in
# as its administrator, and writes Schemathesis's report. dynamic_gate.py reads it.
#
# Usage: api_input.sh http://127.0.0.1:PORT OUT_DIR
# Environment: SCHEMATHESIS_IMAGE; optional MAX_SECONDS, EXAMPLES_PER_OPERATION, and SEED to repeat a
# run. Its own output holds the failing requests, so it goes to OUT_DIR/output.txt, never to the log.
set -euo pipefail

target=${1:?target URL}
out=${2:?output directory}
[[ "$target" =~ ^http://127\.0\.0\.1:[0-9]+$ ]] || { echo "The target must be http://127.0.0.1:PORT." >&2; exit 2; }
root=$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)
mkdir -p "$out"
chmod 777 "$out" # the container writes as its own user

# A 503 with a stated code is how the app says that a feature is not set up; a failed query is a 500.
cat > "$out/schemathesis.toml" <<'TOML'
[checks.not_a_server_error]
expected-statuses = ["2xx", "3xx", "4xx", 503]
TOML

cookie=$(curl --fail --silent --show-error --output /dev/null --dump-header - \
  --header "Origin: $target" --header 'Content-Type: application/json' \
  --data '{"memberId":"example-operator"}' "$target/api/example/session" |
  sed -n 's/^[Ss]et-[Cc]ookie: \(oc_loopback_session=[0-9a-f]*\);.*/\1/p')
[ -n "$cookie" ] || { echo "The example administrator could not sign in." >&2; exit 1; }

# Left out: routes that end this session or belong to deployment modes the example does not run in.
status=0
docker run --rm --network host --volume "$root/apps/web/openapi.json:/openapi.json:ro" --volume "$out:/out" \
  "$SCHEMATHESIS_IMAGE" --config-file /out/schemathesis.toml run /openapi.json --url "$target" \
  --header "Cookie: $cookie" --header "Origin: $target" \
  --exclude-path-regex '^/api/(session|example|platform|sign-in|workspace-exports|members/.*/(remove|revoke))' \
  --checks not_a_server_error --phases fuzzing --mode all --workers 4 --max-redirects 0 --continue-on-failure \
  --max-examples "${EXAMPLES_PER_OPERATION:-10}" --max-time "${MAX_SECONDS:-120}" ${SEED:+--seed "$SEED"} \
  --warnings off --report json --report-json-path /out/report.json > "$out/output.txt" 2>&1 || status=$?
# 1 means that it found failures, which the report holds.
if [ "$status" -gt 1 ]; then echo "Schemathesis stopped with exit code $status." >&2; exit "$status"; fi

if ! curl --fail --silent --output /dev/null --header "Cookie: $cookie" "$target/api/session"; then
  echo "The session ended during the run, so later requests were only refused." >&2
  exit 1
fi
