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
# A 502 or 504 says that another service refused or did not answer, which is all that the cut-off app
# can say. Only the operations whose contract states it may answer it; everywhere else it is a fault.
python3 - "$root/apps/web/openapi.json" >> "$out/schemathesis.toml" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="utf-8") as contract:
    paths = json.load(contract)["paths"]
for path, operations in paths.items():
    for method, operation in operations.items():
        upstream = [int(status) for status in ("502", "504") if status in operation["responses"]]
        if upstream:
            print(f'\n[[operations]]\ninclude-name = {json.dumps(f"{method.upper()} {path}")}')
            print(f'[operations.checks.not_a_server_error]\nexpected-statuses = {["2xx", "3xx", "4xx", 503, *upstream]}')
PY

cookie=$(curl --fail --silent --show-error --output /dev/null --dump-header - \
  --header "Origin: $target" --header 'Content-Type: application/json' \
  --data '{"memberId":"example-operator"}' "$target/api/example/session" |
  sed -n 's/^[Ss]et-[Cc]ookie: \(oc_loopback_session=[0-9a-f]*\);.*/\1/p')
[ -n "$cookie" ] || { echo "The example administrator could not sign in." >&2; exit 1; }

# One contract (POST /api/oauth/token) is so narrow that most random values don't fit it. That makes its
# test slower, not wrong, so filter_too_much may not count as an error of the run.
# Left out: routes that end this session, or shorten it to minutes (session-settings), or belong to
# deployment modes the example does not run in.
# The image's Python runs its threads without a lock, and then some of its own connects fail with "Resource
# temporarily unavailable" although the kernel made the connection. PYTHON_GIL=1 brings the lock back.
status=0
docker run --rm --network host --env PYTHON_GIL=1 --volume "$root/apps/web/openapi.json:/openapi.json:ro" --volume "$out:/out" \
  "$SCHEMATHESIS_IMAGE" --config-file /out/schemathesis.toml run /openapi.json --url "$target" \
  --header "Cookie: $cookie" --header "Origin: $target" \
  --exclude-path-regex '^/api/(session|example|platform|sign-in|workspace-exports|workspace/session-settings|members/.*/(remove|revoke))' \
  --checks not_a_server_error --phases fuzzing --mode all --workers 4 --max-redirects 0 --continue-on-failure \
  --max-examples "${EXAMPLES_PER_OPERATION:-10}" --max-time "${MAX_SECONDS:-120}" ${SEED:+--seed "$SEED"} \
  --suppress-health-check filter_too_much --warnings off --report json --report-json-path /out/report.json > "$out/output.txt" 2>&1 || status=$?
# 1 means that it found failures, which the report holds.
if [ "$status" -gt 1 ]; then echo "Schemathesis stopped with exit code $status." >&2; exit "$status"; fi

# session-settings gets fixed values instead, which it has to refuse, so that the session keeps its length.
for body in '' '{' '[]' '{}' '{"idleMinutes":null,"maxMinutes":null}' '{"idleMinutes":"15","maxMinutes":"\u0000"}' \
  '{"idleMinutes":-1,"maxMinutes":0}' '{"idleMinutes":1.5,"maxMinutes":60}' \
  '{"idleMinutes":2147483648,"maxMinutes":99999999999999999999}' '{"idleMinutes":600,"maxMinutes":60}'; do
  answer=$(curl --silent --output /dev/null --write-out '%{http_code}' --request PUT --data-binary "$body" \
    --header "Cookie: $cookie" --header "Origin: $target" --header 'Content-Type: application/json' \
    "$target/api/workspace/session-settings") || true
  # The log is public, so it names neither the value nor the answer.
  [[ "$answer" == 4?? ]] || { echo "A fixed malformed value was not refused." >&2; exit 1; }
done

if ! curl --fail --silent --output /dev/null --header "Cookie: $cookie" "$target/api/session"; then
  echo "The session ended during the run, so later requests were only refused." >&2
  exit 1
fi
