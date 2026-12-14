#!/usr/bin/env sh
set +x
set -eu

cd "$(dirname "$0")/.."
umask 077
scratch=$(mktemp -d /tmp/open-compliance-portable-test.XXXXXX)
project="open-compliance-portable-test-$(printf '%s' "${scratch##*.}" | tr '[:upper:]' '[:lower:]')"
workspace=approval-example
owned=false

compose() {
    docker compose --env-file /dev/null -p "$project" -f compose.yaml -f deploy/compose/approval-example.yaml "$@"
}

cleanup() {
    result=$?
    trap - EXIT
    if [ "$owned" = true ]; then
        case "$project" in
            open-compliance-portable-test-[a-z0-9][a-z0-9][a-z0-9][a-z0-9][a-z0-9][a-z0-9])
                compose down --volumes >/dev/null || result=1
                ;;
            *) result=1 ;;
        esac
    fi
    python3 - "$scratch" <<'PY' || result=1
import re
import shutil
import sys
from pathlib import Path

path = Path(sys.argv[1])
if path.parent != Path("/tmp") or not re.fullmatch(r"open-compliance-portable-test\.[A-Za-z0-9]{6}", path.name):
    raise SystemExit("Refusing to remove an unexpected fixture directory")
shutil.rmtree(path)
PY
    exit "$result"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

OPEN_COMPLIANCE_PORT=$(python3 - "${OPEN_COMPLIANCE_PORTABLE_TEST_PORT:-0}" <<'PY'
import socket
import sys

port = int(sys.argv[1])
if port and not 1024 <= port <= 65535:
    raise SystemExit("The fixture port must be an unused non-privileged loopback port")
with socket.socket() as sock:
    sock.bind(("127.0.0.1", port))
    print(sock.getsockname()[1])
PY
)
export OPEN_COMPLIANCE_PORT
origin="http://127.0.0.1:$OPEN_COMPLIANCE_PORT"

request() {
    curl --disable --noproxy '*' --silent --show-error --max-time 20 "$@"
}

sign_in() (
    cookie_file=$1
    shift
    code=$(compose exec -T app open-compliance-api issue-access "$@")
    case "$code" in *[!0-9a-f]*) exit 1 ;; esac
    test "${#code}" -eq 64
    status=$(printf '{"code":"%s"}' "$code" | request --fail --output /dev/null --write-out '%{http_code}' \
        --cookie-jar "$cookie_file" --header "Origin: $origin" --header 'Content-Type: application/json' \
        --data-binary @- "$origin/api/session")
    test "$status" = 204
)

bundle_request() (
    cookie_file=$1
    check_id=$2
    requested_workspace=$3
    shift 3
    request --cookie "$cookie_file" --header "Origin: $origin" --header 'Content-Type: application/json' \
        --data-binary "{\"workspaceId\":\"$requested_workspace\"}" "$@" "$origin/api/checks/$check_id/bundle"
)

verify() {
    chmod 0644 "$1"
    docker run --rm --pull never --network none --read-only \
        --mount "type=bind,source=$1,target=/bundle.tar,readonly" "$image" verify-bundle /bundle.tar
}

expect_rejection() {
    if verify "$1" >"$scratch/rejected.json" 2>"$scratch/rejected.log"; then
        printf 'Verifier accepted an invalid fixture\n' >&2
        return 1
    else
        status=$?
    fi
    if [ "$status" -ne 1 ] || [ -s "$scratch/rejected.json" ] \
        || ! grep -Eq "(^|[^[:alnum:]_])$2([^[:alnum:]_]|$)" "$scratch/rejected.log"; then
        printf 'Verifier did not reject the fixture with %s\n' "$2" >&2
        return 1
    fi
    printf 'Offline verifier rejected %s\n' "$2"
}

case "$project" in
    open-compliance-portable-test-[a-z0-9][a-z0-9][a-z0-9][a-z0-9][a-z0-9][a-z0-9]) ;;
    *) exit 1 ;;
esac
test -z "$(compose ps -aq)"
test -z "$(docker volume ls --quiet --filter "label=com.docker.compose.project=$project")"
owned=true
compose up --build -d
request --fail --retry 15 --retry-all-errors --retry-delay 1 --retry-max-time 30 "$origin/api/health" >/dev/null
image=$(docker inspect --type container --format '{{.Image}}' "$(compose ps -q app)")
case "$image" in sha256:*) ;; *) exit 1 ;; esac

operator_cookie="$scratch/operator.cookies"
sign_in "$operator_cookie" "$workspace" bundle-operator operator
request --fail --cookie "$operator_cookie" "$origin/api/check-summaries" >"$scratch/checks.json"
jq -e --arg workspace "$workspace" '.access.workspaceId == $workspace and (.checks | length == 3)' \
    "$scratch/checks.json" >/dev/null

for fixture in 101:passed 102:failed 103:insufficient_evidence; do
    number=${fixture%:*}
    outcome=${fixture#*:}
    check_id=$(jq -er --arg title "Synthetic change approval #$number" --arg outcome "$outcome" \
        '[.checks[] | select(.title == $title and .status == $outcome)] | select(length == 1) | .[0].id' \
        "$scratch/checks.json")
    case "$check_id" in github-approval-*) ;; *) exit 1 ;; esac
    digest=${check_id#github-approval-}
    case "$digest" in *[!0-9a-f]*) exit 1 ;; esac
    test "${#digest}" -eq 64
    printf '%s' "$check_id" >"$scratch/$number.id"
    bundle="$scratch/$number.tar"
    bundle_request "$operator_cookie" "$check_id" "$workspace" --fail --max-filesize 2097152 --output "$bundle"
    verify "$bundle" >"$scratch/verified.json"
    jq -e --arg id "$check_id" --arg outcome "$outcome" --argjson number "$number" '
        .checkId == $id and .ruleVersion == "github.change-approval@1"
        and .recordedOutcome == $outcome and .outcome == $outcome
        and .source == {
            kind: "synthetic_example", repository: "example/approval-demo", repositoryId: null,
            pullRequest: $number, url: null
        }
    ' "$scratch/verified.json" >/dev/null
    printf 'Verified synthetic pull request #%s offline as %s\n' "$number" "$outcome"
done

approved=$(cat "$scratch/101.id")
failed=$(cat "$scratch/102.id")
reviewer_cookie="$scratch/reviewer.cookies"
sign_in "$reviewer_cookie" "$workspace" bundle-reviewer reviewer "$approved"
test "$(bundle_request "$reviewer_cookie" "$failed" "$workspace" -o /dev/null -w '%{http_code}')" = 404
other_cookie="$scratch/other.cookies"
sign_in "$other_cookie" bundle-other bundle-operator operator
test "$(bundle_request "$other_cookie" "$approved" bundle-other -o /dev/null -w '%{http_code}')" = 404
printf 'Bundle authorization rejected an ungranted reviewer and a different workspace\n'

python3 - "$scratch" <<'PY'
import io
import sys
import tarfile
from pathlib import Path

scratch = Path(sys.argv[1])
fixture = scratch / "101.tar"
if fixture.stat().st_size > 2 * 1024 * 1024:
    raise SystemExit("Bundle fixture exceeds its test size limit")
expected = {"manifest.json", "capture.json", "evidence.json"}
with tarfile.open(fixture, "r:") as original, \
        tarfile.open(scratch / "altered.tar", "w", format=tarfile.USTAR_FORMAT) as altered, \
        tarfile.open(scratch / "missing.tar", "w", format=tarfile.USTAR_FORMAT) as missing:
    for member in original:
        if member.name not in expected or not member.isreg() or member.size > 1024 * 1024:
            raise SystemExit("Unexpected member in the bounded test fixture")
        expected.remove(member.name)
        data = original.extractfile(member).read()
        if member.name == "evidence.json":
            # Change the bytes while keeping the member valid JSON and the TAR valid.
            data += b"\n"
            member.size = len(data)
        else:
            missing.addfile(member, io.BytesIO(data))
        altered.addfile(member, io.BytesIO(data))
    if expected:
        raise SystemExit("The original fixture lacks a required member")
PY
expect_rejection "$scratch/altered.tar" digest_mismatch
expect_rejection "$scratch/missing.tar" missing_file
