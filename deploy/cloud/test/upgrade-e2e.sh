#!/bin/bash
# Upgrades a server through published releases with real-looking data, then rebuilds it from its last
# backup on a fresh server, the way an operator would after losing it:
#
#   1. Starts the oldest version with the approval example (Open Compliance's own synthetic program:
#      controls, policies, evidence and private evidence files), exports a check's verification
#      bundle as its operator and takes a backup of it.
#   2. Installs a server with the host script of that version and restores the backup onto it.
#   3. For each later version, does what `opencompliance update VERSION` does: a backup with the old
#      version's tools, the checkout moved to the new image's commit, the new host script's steps.
#      After each step the app must be ready, no table may have lost rows, and the new image must
#      verify the exported bundle offline (without a network).
#   4. Takes a last backup, deletes the server with its data, installs and starts a new one with
#      secrets of its own, and runs `opencompliance restore` with the backup and the kept encryption
#      secret, which checks the restored copy before it starts the app.
#   5. Starts the newest older version with other migrations on the upgraded database, which must
#      refuse to run.
#
# Needs root, git, Docker with Compose, curl, openssl and python3; pulls the images. It never touches
# a Compose project of its own name that it did not create, and removes everything it made.
# Two runs on one Docker daemon need different project names and ports, or a daemon each: the host
# script names its Compose project opencompliance, and so does this test unless OC_TEST_PROJECT
# names another (the example then runs as OC_TEST_PROJECT-example). With another name the backup
# before an update is taken by the old version's backup function instead of its whole command.
#   sudo deploy/cloud/test/upgrade-e2e.sh IMAGE VERSION VERSION...
#   sudo deploy/cloud/test/upgrade-e2e.sh ghcr.io/1lker/opencompliance 0.1.0 0.1.1 main
# OC_TEST_HTTPS_PORT (default 443) moves the proxy's port and OC_TEST_EXAMPLE_PORT (default 13002)
# the example's; both are bound to 127.0.0.1 only.
set -euo pipefail
image=${1:?image, such as ghcr.io/1lker/opencompliance}
shift
[ "$#" -ge 2 ] || { echo "name at least two versions, oldest first" >&2; exit 2; }
versions=("$@")
repo=$(cd "$(dirname "$0")/../../.." && pwd)
port=${OC_TEST_HTTPS_PORT:-443}
root=$(mktemp -d)
domain=compliance.test.example
host_project=${OC_TEST_PROJECT:-opencompliance}
example_project=${OC_TEST_PROJECT:+$OC_TEST_PROJECT-example}
example_project=${example_project:-oc-upgrade-example}
[[ "$host_project" =~ ^[a-z0-9][a-z0-9_-]*$ ]] || { echo "OC_TEST_PROJECT is not a Compose project name" >&2; exit 2; }
example_port=${OC_TEST_EXAMPLE_PORT:-13002}
failures=0
created=()

log() { printf '\n== %s\n' "$*"; }
check() {
    local description=$1; shift
    if "$@"; then printf 'ok   %s\n' "$description"; else printf 'FAIL %s\n' "$description"; failures=$((failures + 1)); fi
}

# A project of this name that this run did not create: one of its containers was started from a
# directory outside this run's own.
foreign() {
    local directories
    # When Docker cannot say, the project is treated as someone else's.
    directories=$(docker ps -aq --filter "label=com.docker.compose.project=$1" \
        | xargs -r docker inspect --format '{{ index .Config.Labels "com.docker.compose.project.working_dir" }}') || return 0
    [ -n "$directories" ] || return 1
    grep -qv "^$root/" <<<"$directories"
}
# Called before this run first starts a project: refuses to run next to a real server or another run.
claim() {
    if docker compose ls -a --format json | python3 -c 'import json,sys; sys.exit(0 if any(p["Name"] == sys.argv[1] for p in json.load(sys.stdin)) else 1)' "$1"; then
        echo "a Compose project named $1 already runs on this Docker host; not touching it" >&2
        exit 1
    fi
    created+=("$1")
}
for project in "$host_project" "$example_project"; do (claim "$project"); done

# Removes only what this run started, and never a project that holds someone else's containers.
cleanup() {
    local project
    for project in ${created[@]+"${created[@]}"}; do
        if foreign "$project"; then
            echo "the Compose project $project holds containers this run did not start; leaving it" >&2
        else
            docker compose -p "$project" down -v --remove-orphans >/dev/null 2>&1 || true
        fi
    done
    rm -rf "$root"
}
trap cleanup EXIT

revision_of() {
    docker image inspect --format '{{ index .Config.Labels "org.opencontainers.image.revision" }}' "$image:$1"
}

# Row counts of every table, as "table count" lines. Takes the command that runs docker compose.
count_rows() {
    "$@" exec -T db psql -U portable -d portable -AtF ' ' -c "
        SELECT table_name, (xpath('/row/c/text()', query_to_xml(format('SELECT count(*) AS c FROM public.%I', table_name), false, true, '')))[1]::text
        FROM information_schema.tables WHERE table_schema = 'public' AND table_type = 'BASE TABLE' ORDER BY 1"
}

# Sign-in state that a backup leaves out on purpose, migration bookkeeping, and the frameworks
# of the test catalogue and the tests of the starter controls, which every start writes again from
# the release's own lists. So are the EPSS scores, but in the background once the app is ready: a
# backup taken before that is done holds none of them.
transient='^(sessions|access_codes|oidc_login_attempts|identity_invitations|first_setup_token|_sqlx_migrations|shipped_starter_control_tests|shipped_test_rule_frameworks|exploit_likelihoods)$'

# Every table of BEFORE still exists in AFTER with at least as many rows ("same": exactly as many).
compare_counts() {
    local before=$1 after=$2 mode=${3:-kept}
    python3 - "$before" "$after" "$mode" "$transient" <<'PY'
import re, sys
before_path, after_path, mode, transient = sys.argv[1:]
def read(path):
    rows = {}
    for line in open(path):
        name, count = line.split()
        rows[name] = int(count)
    return rows
before, after = read(before_path), read(after_path)
bad = []
for name, count in sorted(before.items()):
    if re.match(transient, name):
        continue
    if name not in after:
        bad.append(f"{name}: table gone ({count} rows before)")
    elif after[name] < count or (mode == "same" and after[name] != count):
        bad.append(f"{name}: {count} rows before, {after[name]} after")
for line in bad:
    print(f"     {line}")
total = sum(c for n, c in before.items() if not re.match(transient, n))
print(f"     {len(before)} tables, {total} rows compared")
sys.exit(1 if bad else 0)
PY
}

# The exported bundle, verified offline by VERSION's image; prints the verdict's first line.
verify_bundle() {
    local output
    output=$(docker run --rm --network none -v "$root/bundle.tar:/bundle.tar:ro" "$image:$1" verify-bundle /bundle.tar 2>&1) \
        || { printf '     %s\n' "$output" | tail -n 3; return 1; }
    printf '     %.160s\n' "$output"
}

# The release the server reports, from versions that report one.
server_release() {
    local body
    # The answer is read as JSON text and never run.
    body=$(curl -fsS -k --noproxy "*" --max-time 10 --connect-to "$domain:443:127.0.0.1:$port" "https://$domain/api/health/live" 2>/dev/null) \
        || { echo "not reported"; return; }
    python3 -c 'import json,sys; print(json.loads(sys.argv[1]).get("version", "not reported"))' "$body" 2>/dev/null || echo "not reported"
}

ready() {
    # The proxy answers only its own host name, without a port.
    curl -fsS -k --noproxy "*" --max-time 10 --connect-to "$domain:443:127.0.0.1:$port" "https://$domain/api/health/ready" >/dev/null
}
wait_ready() {
    local attempt
    for attempt in $(seq 1 30); do ready && return 0; sleep 4; done
    return 1
}

# A server's directories, as cloud-init leaves them: deploy.env, a clone of the repository, the data
# directory with settings.env.
make_server() {
    local dir=$1 version=$2
    mkdir -p "$dir/etc" "$dir/data"
    cat >"$dir/etc/deploy.env" <<CFG
OC_CLOUD='generic'
OC_DOMAIN='$domain'
OC_ADMIN_EMAIL='admin@example.com'
OC_IMAGE='$image'
OC_VERSION='$version'
CFG
    printf 'OPEN_COMPLIANCE_HTTPS_BIND=127.0.0.1\nOPEN_COMPLIANCE_HTTPS_PORT=%s\n' "$port" >"$dir/data/settings.env"
    git -c advice.detachedHead=false clone --quiet "$root/origin.git" "$dir/src"
    git -C "$dir/src" -c advice.detachedHead=false checkout --quiet --detach "$(revision_of "$version")"
}

use_server() { export OC_CONFIG="$1/etc/deploy.env" OC_SRC="$1/src" OC_DATA="$1/data"; }

# Versions before readable_checkout relied on the clone's own modes.
readable() { if declare -F readable_checkout >/dev/null; then readable_checkout; fi; }

# What install.sh's main does after the system packages, with the host script in the checkout now.
host_steps() {
    # shellcheck source=deploy/cloud/host/install.sh
    (. "$OC_SRC/deploy/cloud/host/install.sh" && PROJECT=$host_project && load_config && ensure_secrets \
        && ensure_placeholder_certificate app "$OC_DOMAIN" && readable && write_compose_env && "$@")
}

compose_args() {
    local files file
    files=$(sed -n 's/^COMPOSE_FILE=//p' "$OC_SRC/.env" | tail -n 1)
    printf '%s\n' -p "$host_project"
    IFS=: read -r -a list <<<"$files"
    for file in "${list[@]}"; do printf '%s\n' -f "$file"; done
}

restore_into_server() {
    local backup=$1 args
    mapfile -t args < <(compose_args)
    (cd "$OC_SRC" && docker compose "${args[@]}" up -d --wait db)
    (cd "$OC_SRC" && scripts/workspace-recovery.sh restore "$backup" "${args[@]}")
}

host() { (cd "$OC_SRC" && docker compose "$@"); }

count_backups() {
    if [ -d "$OC_DATA/backups" ]; then find "$OC_DATA/backups" -mindepth 1 -maxdepth 1 -type d | wc -l; else echo 0; fi
}

# An `opencompliance` command of the version in the checkout. Under another project name, the same
# command's function with the name replaced: the released script has it fixed.
host_cli() {
    if [ "$host_project" = opencompliance ]; then "$cli" "$@"; return; fi
    local command=cmd_${1//-/_}
    shift
    # shellcheck disable=SC1090
    (set -- help "$@" && . "$cli" >/dev/null && shift && PROJECT=$host_project && load_config && "$command" "$@")
}

# --- Pull every version and keep a bare copy of the repository as the servers' origin.
log "pulling ${versions[*]}"
for version in "${versions[@]}"; do
    docker pull -q "$image:$version" >/dev/null
    revision=$(revision_of "$version")
    [[ "$revision" =~ ^[0-9a-f]{40}$ ]] || { echo "$image:$version names no source revision" >&2; exit 1; }
    printf '%s is %s\n' "$version" "${revision:0:12}"
done
git clone --quiet --mirror "$repo" "$root/origin.git"
# The servers fetch the image's commit by its hash.
git -C "$root/origin.git" config uploadpack.allowAnySHA1InWant true
for version in "${versions[@]}"; do
    git -C "$root/origin.git" cat-file -e "$(revision_of "$version")^{commit}" \
        || { echo "the repository has no commit $(revision_of "$version") of $version; fetch it first" >&2; exit 1; }
done

# --- 1. The example program on the oldest version, and a backup of it.
first=${versions[0]}
log "1. the approval example on $first"
git -c advice.detachedHead=false clone --quiet "$root/origin.git" "$root/example"
git -C "$root/example" -c advice.detachedHead=false checkout --quiet --detach "$(revision_of "$first")"
example() {
    (cd "$root/example" && OPEN_COMPLIANCE_IMAGE=$image OPEN_COMPLIANCE_VERSION=$first OPEN_COMPLIANCE_PORT=$example_port \
        "$@")
}
example_files=(-p "$example_project" -f compose.yaml -f compose.image.yaml -f deploy/compose/approval-example.yaml)
claim "$example_project"
example docker compose "${example_files[@]}" up -d --wait --wait-timeout 600
check "the example is ready on $first" \
    curl -fsS --noproxy "*" --max-time 10 "http://127.0.0.1:$example_port/api/health/ready" -o /dev/null
# A check's verification bundle, as the example's operator downloads it.
example_url=http://127.0.0.1:$example_port
example_api() {
    curl -fsS --noproxy "*" --max-time 60 -b "$root/cookies" -c "$root/cookies" -H "Origin: $example_url" \
        -H 'Content-Type: application/json' "$@"
}
check "the example signs its operator in" \
    example_api -o /dev/null -X POST -d '{"memberId":"example-operator"}' "$example_url/api/example/session"
bundle_check=$(example docker compose "${example_files[@]}" exec -T db psql -U portable -d portable -Atc \
    "SELECT check_id FROM github_change_captures WHERE workspace_id = 'approval-example' ORDER BY check_id LIMIT 1")
check "the operator exports the verification bundle of $bundle_check" \
    example_api -o "$root/bundle.tar" -X POST -d '{"workspaceId":"approval-example"}' "$example_url/api/checks/$bundle_check/bundle"
chmod 0644 "$root/bundle.tar"
check "$first verifies the bundle offline" verify_bundle "$first"
# The server hands its first notices to the members' inboxes in the background, a few at a time.
# A backup taken before it is done is finished by the restored server, which then has more rows.
example_notices_sent() {
    local attempt waiting
    for attempt in $(seq 1 60); do
        waiting=$(example docker compose "${example_files[@]}" exec -T db psql -U portable -d portable -Atc \
            "SELECT count(*) FROM notification_events WHERE processed_at IS NULL AND failed_at IS NULL") || return 1
        [ "$waiting" = 0 ] && return 0
        sleep 2
    done
    printf '     %s notices still wait\n' "$waiting"
    return 1
}
check "the example has handed out its notices" example_notices_sent
# Counted after the export, which records access events, as the backup sees the database.
count_rows example docker compose "${example_files[@]}" >"$root/counts-example"
printf '     %s tables, %s rows\n' "$(wc -l <"$root/counts-example")" "$(awk '{s += $2} END {print s}' "$root/counts-example")"
check "the example holds evidence files" grep -qE '^github_change_captures [1-9]' "$root/counts-example"
example scripts/workspace-recovery.sh backup "$root/example-backup" "${example_files[@]}"
check "the example backup holds the database and the evidence" \
    sh -c "test -s '$root/example-backup/database.dump' && test -s '$root/example-backup/evidence.tar'"
example docker compose "${example_files[@]}" down -v --remove-orphans >/dev/null

# --- 2. A server on the oldest version, with the example restored onto it.
log "2. a server on $first with the backup restored"
make_server "$root/server" "$first"
use_server "$root/server"
cli="$OC_SRC/deploy/cloud/host/opencompliance"
claim "$host_project"
host_steps restore_into_server "$root/example-backup"
host_steps start_stack
check "the server on $first is ready" wait_ready
count_rows host >"$root/counts-$first"
check "the restored server holds every row of the example" compare_counts "$root/counts-example" "$root/counts-$first" same
password=$(cat "$OC_DATA/secrets/postgres-password")
secret=$(cat "$OC_DATA/secrets/encryption-secret")

# --- 3. Each update, as `opencompliance update VERSION` runs it.
previous=$first
for target in "${versions[@]:1}"; do
    log "3. update $previous -> $target"
    update_started=$SECONDS
    backups_before=$(count_backups)
    check "the $previous tools take a backup before the update" host_cli backup
    check "the backup is kept on the server" \
        test "$(count_backups)" -gt "$backups_before"
    sed -i "s/^OC_VERSION=.*/OC_VERSION='$target'/" "$OC_CONFIG"
    # The old host script pulls and moves the checkout, then the new one runs.
    # shellcheck source=deploy/cloud/host/install.sh
    (. "$OC_SRC/deploy/cloud/host/install.sh" && PROJECT=$host_project && load_config && pull_image && { align_checkout || true; })
    check "the checkout is at $target's commit" test "$(git -C "$OC_SRC" rev-parse HEAD)" = "$(revision_of "$target")"
    host_steps start_stack
    check "the server on $target is ready" wait_ready
printf 'time the update to %s took %s s, backup included\n' "$target" "$((SECONDS - update_started))"
    check "the app runs $target" test "$(docker inspect --format '{{.Config.Image}}' "$(host ps -q app)")" = "$image:$target"
    count_rows host >"$root/counts-$target"
    check "no table lost rows from $previous to $target" compare_counts "$root/counts-$previous" "$root/counts-$target"
    check "the update kept the database password and the encryption secret" \
        test "$password $secret" = "$(cat "$OC_DATA/secrets/postgres-password") $(cat "$OC_DATA/secrets/encryption-secret")"
    check "$target verifies the bundle $first exported, offline" verify_bundle "$target"
    printf 'the server reports release %s\n' "$(server_release)"
    previous=$target
done
last=$previous

# --- 4. The server is lost: rebuild it from its last backup and the encryption secret.
log "4. restore $last's backup onto a new server"
check "a last backup is taken on $last" host_cli backup
backup=$(find "$OC_DATA/backups" -mindepth 1 -maxdepth 1 -type d | sort | tail -1)
cp -a "$backup" "$root/last-backup"
install -m 0600 "$OC_DATA/secrets/encryption-secret" "$root/kept-encryption-secret"
host down -v --remove-orphans >/dev/null
rm -rf "$root/server"

rebuild_started=$SECONDS
make_server "$root/new-server" "$last"
use_server "$root/new-server"
cli="$OC_SRC/deploy/cloud/host/opencompliance"
if grep -q '^cmd_restore()' "$cli"; then
    # As an operator does it: the new server is installed and running, with secrets of its own, and
    # `opencompliance restore` replaces its records and its encryption secret with the kept ones.
    host_steps start_stack
    check "the new server is ready before the restore" wait_ready
    check "the new server made an encryption secret of its own" \
        sh -c "! cmp -s '$root/kept-encryption-secret' '$OC_DATA/secrets/encryption-secret'"
    # A backup that is not whole is refused while the server still has everything.
    cp -a "$root/last-backup" "$root/damaged-backup"
    printf 'x' >>"$root/damaged-backup/database.dump"
    refuses_damaged() { ! host_cli restore "$root/damaged-backup" >/dev/null 2>&1 && [ ! -e "$OC_DATA/restore-unfinished" ]; }
    check "a damaged backup is refused before anything is deleted" refuses_damaged
    check "the new server still runs after the refusal" ready
    restore_log=$(host_cli restore "$root/last-backup" --encryption-secret "$root/kept-encryption-secret" 2>&1) && restored=0 || restored=$?
    printf '%s\n' "$restore_log" | grep -F '[opencompliance]' | tail -n 12 | sed 's/^/     /'
    check "opencompliance restore puts the backup on the new server" test "$restored" = 0
    check "the restore checked the evidence files and the encryption secret" grep -q 'checked: the evidence files match' <<<"$restore_log"
    check "the new server has the kept encryption secret" cmp -s "$root/kept-encryption-secret" "$OC_DATA/secrets/encryption-secret"
    check "the restore says how to sign in and how to confirm the copy" \
        awk '/sign-in-code/ { a = 1 } /confirm production/ { b = 1 } END { exit !(a && b) }' <<<"$restore_log"
else
    # Versions before `opencompliance restore`: the steps by hand, before the app first starts.
    install -d -m 0700 "$OC_DATA/secrets"
    install -m 0600 "$root/kept-encryption-secret" "$OC_DATA/secrets/encryption-secret"
    check "the backup restores onto the new server" host_steps restore_into_server "$root/last-backup"
    recovery=$(host run --rm --no-deps -T app verify-recovery 2>&1) && recovered=0 || recovered=$?
    printf '%s\n' "$recovery" | tail -n 3 | sed 's/^/     /'
    check "verify-recovery passes on the new server" test "$recovered" = 0
    check "the restored evidence files match the database" grep -qE '"privateEvidence":"(verified|not_referenced)"' <<<"$recovery"
    check "the encryption secret opens what it sealed" grep -qE '"encryptionSecret":"(verified|not_referenced)"' <<<"$recovery"
    host_steps start_stack
fi
check "the new server is ready" wait_ready
printf 'time the new server was ready %s s after the rebuild started (images already pulled)\n' "$((SECONDS - rebuild_started))"
count_rows host >"$root/counts-restored"
check "the new server holds every row of the last backup" compare_counts "$root/counts-$last" "$root/counts-restored" same
identity=$(host exec -T app open-compliance-api instance-identity 2>&1 || true)
check "the restored server keeps collection paused until someone confirms it" grep -q unconfirmed <<<"$identity"
if grep -q '^cmd_confirm()' "$cli"; then
    check "opencompliance confirm production resumes collection" \
        grep -q '"mode":"production"' <<<"$(host_cli confirm production 2>/dev/null)"
fi

# --- 5. Going back is refused: an older version must not start on a database a newer one migrated.
# The newest older version whose migrations differ; releases without a migration share a schema.
migrations_of() { git -C "$root/origin.git" rev-parse "$(revision_of "$1"):apps/api/migrations"; }
older=""
for ((index = ${#versions[@]} - 2; index >= 0; index--)); do
    if [ "$(migrations_of "${versions[$index]}")" != "$(migrations_of "$last")" ]; then
        older=${versions[$index]}
        break
    fi
done
if [ -z "$older" ]; then
    printf 'skip no older version has other migrations than %s\n' "$last"
else
    log "5. start $older on $last's database"
    host stop app >/dev/null
    if (cd "$OC_SRC" && OPEN_COMPLIANCE_VERSION=$older timeout 120 docker compose run --rm --no-deps -T app >"$root/downgrade.log" 2>&1); then
        downgrade=0
    else
        downgrade=$?
    fi
    grep -m 3 -iE 'error|migrat' "$root/downgrade.log" | sed 's/^/     /' || tail -n 3 "$root/downgrade.log" | sed 's/^/     /'
    # 0 or 124 (timeout's): the old version served the newer database.
    check "$older refuses $last's database" sh -c "[ '$downgrade' != 0 ] && [ '$downgrade' != 124 ]"
fi

[ "$failures" = 0 ] || { printf '\n%s check(s) failed\n' "$failures"; host logs --tail 50 || true; exit 1; }
printf '\nall checks passed: %s, restored onto a new server\n' "${versions[*]}"
