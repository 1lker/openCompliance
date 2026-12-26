#!/usr/bin/env sh
set +x
set -eu
umask 077
cd "$(dirname "$0")/.."
exec python3 - <<'PY'
import hashlib
import http.cookiejar
import json
import os
import secrets
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

LEGACY = "7ec1dc9d2ae9ab1250c6562476fb097afc48434e"
WORKSPACE = "recovery-fixture"
REPOSITORY = "example/recovery-fixture"
CHECKED_AT = "2026-01-15T12:00:00.123456Z"
REVIEWED_AT = "2026-01-15T11:30:00.654321Z"
OLD_SESSION = "ab" * 32
OLD_CODE = "cd" * 32
FORMAT = "open-compliance-postgres-v1"


class TestFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise TestFailure(message)


def execute(args, data=None, environment=None):
    result = subprocess.run(args, input=data, env=environment, capture_output=True)
    require(result.returncode == 0, f"{args[0]} failed during {phase} (exit {result.returncode})")
    return result.stdout


def sql_string(value):
    return "'" + value.replace("'", "''") + "'"


def token_digest(value):
    return hashlib.sha256(value.encode()).hexdigest()


def sha256_file(path):
    checksum = hashlib.sha256()
    with path.open("rb") as source:
        for chunk in iter(lambda: source.read(64 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def build_legacy_release():
    execute(["git", "merge-base", "--is-ancestor", LEGACY, "HEAD"])
    with subprocess.Popen(["git", "archive", LEGACY], stdout=subprocess.PIPE, stderr=subprocess.DEVNULL) as archive:
        try:
            image = subprocess.run(["docker", "build", "-q", "-"], stdin=archive.stdout, capture_output=True)
        finally:
            archive.stdout.close()
        archive_status = archive.wait()
    require(image.returncode == 0, "Docker could not build the pinned legacy release. "
            "Set OPEN_COMPLIANCE_RECOVERY_TEST_LEGACY_IMAGE to a published image of it to skip the build")
    require(archive_status == 0, "Could not stream the pinned legacy release from Git")
    return image.stdout.decode().strip()


def historical_fixture():
    head = "a" * 40
    capture = json.dumps({
        "formatVersion": 1,
        "repository": REPOSITORY,
        "pullRequest": 77,
        "evaluation": {"ruleVersion": "github.change-approval@1", "outcome": "passed"},
        "snapshot": {
            "authorId": 1, "mergedAt": "2026-01-15T12:00:00.234567Z", "headSha": head,
            "reviewsComplete": True, "dismissalHistoryComplete": True,
            "reviews": [{"id": 11, "reviewerId": 2, "submittedAt": REVIEWED_AT, "state": "approved", "commitSha": head}],
            "dismissals": [],
        },
        "reviewFailure": None,
        "dismissalFailure": None,
    }, sort_keys=True, separators=(",", ":"))
    check = "github-approval-" + hashlib.sha256(capture.encode()).hexdigest()
    history = f"""
INSERT INTO workspaces (id) VALUES ('{WORKSPACE}');
INSERT INTO workspace_members (workspace_id, member_id, role) VALUES
    ('{WORKSPACE}', 'owner', 'operator'), ('{WORKSPACE}', 'reviewer', 'reviewer');
INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule) VALUES
    ('{WORKSPACE}', '{check}', 'Historical approval', 'Approval evidence for GitHub pull request #77.',
     '{REPOSITORY}', '{CHECKED_AT}', 'passed', 'Review the final commit before merge.'),
    ('{WORKSPACE}', 'private-check', 'Unshared internal check', 'Synthetic history',
     '{REPOSITORY}', '{CHECKED_AT}', 'failed', 'Review required.');
INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source) VALUES
    ('{WORKSPACE}', 'review-event', '{check}', 'Pull request review', 'Independent approval of the final commit.',
     '{REVIEWED_AT}', 'GitHub REST pull request reviews');
INSERT INTO github_change_captures (workspace_id, check_id, record)
    VALUES ('{WORKSPACE}', '{check}', {sql_string(capture)}::jsonb);
INSERT INTO review_grants (workspace_id, member_id, check_id) VALUES ('{WORKSPACE}', 'reviewer', '{check}');
INSERT INTO access_events (workspace_id, member_id, kind, check_id, occurred_at)
    VALUES ('{WORKSPACE}', 'owner', 'github_evidence_captured', '{check}', '{CHECKED_AT}');
INSERT INTO oidc_identities (workspace_id, issuer, subject, member_id)
    VALUES ('{WORKSPACE}', 'https://recovery.example.invalid', 'fixture-subject', 'reviewer');
INSERT INTO sessions (digest, workspace_id, member_id)
    VALUES (decode('{token_digest(OLD_SESSION)}', 'hex'), '{WORKSPACE}', 'owner');
INSERT INTO access_codes (digest, workspace_id, member_id)
    VALUES (decode('{token_digest(OLD_CODE)}', 'hex'), '{WORKSPACE}', 'owner');
"""
    historical_auth = f"""
INSERT INTO sessions (digest, workspace_id, member_id, authentication_method, identity_issuer,
                      identity_subject, identity_acr, oidc_generation)
    VALUES (decode(repeat('31', 32), 'hex'), '{WORKSPACE}', 'reviewer', 'oidc',
            'https://recovery.example.invalid', 'fixture-subject', '2', 5);
INSERT INTO oidc_login_attempts (state_digest, workspace_id, pending, browser_digest, oidc_generation)
    VALUES (decode(repeat('32', 32), 'hex'), '{WORKSPACE}', '{{}}', decode(repeat('33', 32), 'hex'), 5);
INSERT INTO oidc_session_policy (id, fingerprint, generation) VALUES (true, decode(repeat('34', 32), 'hex'), 5)
    ON CONFLICT (id) DO UPDATE SET fingerprint = EXCLUDED.fingerprint, generation = EXCLUDED.generation;
"""
    return history, historical_auth, check



HISTORY = """
SET TIME ZONE 'UTC';
SELECT jsonb_build_object(
    'migrations', (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.version) FROM _sqlx_migrations m),
    'workspaces', (SELECT jsonb_agg(to_jsonb(w) ORDER BY w.id) FROM workspaces w),
    'members', (SELECT jsonb_agg(to_jsonb(m) ORDER BY m.workspace_id, m.member_id) FROM workspace_members m),
    'checks', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.workspace_id, c.id) FROM checks c),
    'observations', (SELECT jsonb_agg(to_jsonb(o) ORDER BY o.workspace_id, o.id) FROM observations o),
    'captures', (SELECT jsonb_agg(to_jsonb(c) ORDER BY c.workspace_id, c.check_id) FROM github_change_captures c),
    'grants', (SELECT jsonb_agg(to_jsonb(g) ORDER BY g.workspace_id, g.member_id, g.check_id) FROM review_grants g),
    'audit', (SELECT jsonb_agg(to_jsonb(a) ORDER BY a.id) FROM access_events a),
    'identities', (SELECT jsonb_agg(to_jsonb(i) ORDER BY i.workspace_id, i.issuer, i.subject) FROM oidc_identities i),
    'authentication_policy', (SELECT jsonb_agg(to_jsonb(p)) FROM oidc_session_policy p)
);
"""

AUTH_ROWS = """
SELECT (SELECT count(*) FROM sessions), (SELECT count(*) FROM access_codes),
       (SELECT count(*) FROM oidc_login_attempts), (SELECT count(*) FROM oidc_session_policy);
"""


def run(scratch):
    global phase
    prefix = "open-compliance-recovery-test-" + secrets.token_hex(5)
    source, target = prefix + "-source", prefix + "-target"
    owned = []
    ext_cleanup = {"projects": [], "containers": [], "networks": []}
    environment = os.environ.copy()
    published_port = int(environment.get("OPEN_COMPLIANCE_RECOVERY_TEST_PORT", "0"))
    with socket.socket() as reservation:
        reservation.bind(("127.0.0.1", published_port))
        port = reservation.getsockname()[1]
    origin = f"http://127.0.0.1:{port}"
    pg_password = secrets.token_hex(16)
    environment["OPEN_COMPLIANCE_POSTGRES_PASSWORD"] = pg_password
    environment["OPEN_COMPLIANCE_RECOVERY_FIXTURE_MODE"] = ""
    image = environment.get("OPEN_COMPLIANCE_RECOVERY_TEST_IMAGE")
    phase = "preparing the pinned historical release image"
    legacy_image = environment.get("OPEN_COMPLIANCE_RECOVERY_TEST_LEGACY_IMAGE") or build_legacy_release()
    overrides = {}
    for project, candidate in [(source, legacy_image), (target, image)]:
        override = scratch / f"{project}.yaml"
        image_override = f"    image: {json.dumps(candidate)}\n    build: !reset null\n" if candidate else ""
        override.write_text(f"""services:
  app:
{image_override}    restart: "no"
    environment: !override
      APP_ORIGIN: {json.dumps(origin)}
      DATABASE_URL: postgres://portable:{pg_password}@db:5432/portable
      OPEN_COMPLIANCE_AUTH_MODE: "${{OPEN_COMPLIANCE_RECOVERY_FIXTURE_MODE:-}}"
    ports: !override
      - "127.0.0.1:{port}:3000"
""")
        overrides[project] = override

    def options(project):
        return ["--env-file", "/dev/null", "-p", project, "-f", "compose.yaml", "-f", str(overrides[project])]

    def compose(project, *args, data=None):
        return execute(["docker", "compose", *options(project), *args], data, environment)

    def sql(project, statement):
        return compose(project, "exec", "-T", "--user", "postgres", "db", "psql", "-X", "-qAt", "-1",
                       "-U", "portable", "-d", "portable", "-v", "ON_ERROR_STOP=1", "-f", "-",
                       data=statement.encode()).decode().strip()

    def recovery(operation, project, directory, expected_error=None):
        args = ["scripts/workspace-recovery.sh", operation, str(directory), *options(project)]
        if expected_error is None:
            return execute(args, environment=environment)
        result = subprocess.run(args, env=environment, capture_output=True)
        require(result.returncode != 0, f"{operation} unexpectedly succeeded during {phase}")
        require(expected_error.encode() in result.stderr,
                f"{operation} did not report the expected diagnostic during {phase}: {expected_error}")

    def request(path, *, method="GET", data=None, cookie_jar=None, headers=None):
        jar = cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar()
        client = build_opener(ProxyHandler({}), HTTPCookieProcessor(jar))
        request_headers = {"Origin": origin, **(headers or {})}
        if data is not None:
            request_headers["Content-Type"] = "application/json"
            data = json.dumps(data).encode()
        request = Request(origin + path, data=data, headers=request_headers, method=method)
        try:
            response = client.open(request, timeout=3)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.read()

    def wait_for(check, description):
        for _ in range(80):
            try:
                if check():
                    return
            except (OSError, URLError):
                pass
            time.sleep(0.5)
        raise TestFailure(description)

    def sign_in(code):
        jar = http.cookiejar.CookieJar()
        status, _ = request("/api/session", method="POST", data={"code": code}, cookie_jar=jar)
        require(status == 204, f"Fresh access code failed during {phase} (HTTP {status})")
        return jar

    try:
        phase = "setting up the dedicated source and target projects"
        for project in (source, target):
            require(not compose(project, "ps", "-aq").strip(), "Fixture project already has containers")
            require(not execute(["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]).strip(),
                    "Fixture project already has volumes")
            owned.append(project)
            compose(project, "up", "-d", "--wait", "db")
        for candidate in (legacy_image, image):
            if candidate:
                execute(["docker", "image", "inspect", candidate])

        phase = "applying historical migrations and loading evidence"
        fixture, historical_auth, check = historical_fixture()
        compose(source, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "app")
        wait_for(lambda: request("/api/health")[0] == 200, "Historical release did not become healthy")
        sql(source, fixture)
        require(sql(source, "SELECT string_agg(version::text, ',' ORDER BY version) FROM _sqlx_migrations WHERE success;")
                == "1,2,3,4,5,6,7,9", "Historical release did not produce the expected migration history")
        # The pinned historical release (LEGACY) serves only /api/checks; the paged routes exist from the upgraded image on.
        status, body = request("/api/checks", headers={"Cookie": f"oc_loopback_session={OLD_SESSION}"})
        require(status == 200 and {item["id"] for item in json.loads(body)["checks"]} == {check, "private-check"},
                "Historical release could not read its fixture evidence before backup")
        compose(source, "stop", "app")
        print("Historical release applied its migrations and read the fixture before backup", flush=True)
        sql(source, historical_auth)
        original = sql(source, HISTORY)
        require(sql(source, AUTH_ROWS) == "2|1|1|1", "Historical auth fixtures were not populated")
        require(sql(source, "SELECT to_regclass('public.github_collection_runs') IS NULL;") == "t", "Historical source unexpectedly has current schema")

        phase = "first nested backup and overwrite refusal"
        backup = scratch / "nested" / "archives" / "legacy"
        recovery("backup", source, backup)
        archive, manifest = backup / "database.dump", backup / "manifest"
        digest = sha256_file(archive)
        manifest_bytes = manifest.read_bytes()
        manifest_doc = json.loads(manifest_bytes)
        require(manifest_doc.get("format") == "open-compliance-postgres-v3"
                and manifest_doc.get("storageMode") == "inline"
                and manifest_doc.get("databaseDigest") == digest
                and bool(manifest_doc.get("backupTakenAt"))
                and isinstance(manifest_doc.get("secretReferences"), list),
                "Backup manifest did not bind the written archive in v3 JSON format")
        recovery("backup", source, backup, "Choose a backup directory that does not exist.")
        require(sha256_file(archive) == digest and manifest.read_bytes() == manifest_bytes,
                "The duplicate backup changed the original files")
        require(sql(source, AUTH_ROWS) == "2|1|1|1", "Backup altered source credentials or policy")
        print("Exclusive nested backup and overwrite refusal passed", flush=True)

        phase = "refusing backup when deployed database settings drift from Compose"
        drift = scratch / "deployed-drift.yaml"
        rejected = scratch / "rejected-drift"
        for service, key, value, diagnostic in [
            ("app", "DATABASE_URL", f"postgres://portable:{pg_password}@db:5432/other_database",
             "The deployed app is not using the bundled Compose database."),
            ("app", "DATABASE_URL", f"postgres://portable:{pg_password}@example.invalid:5432/portable",
             "The deployed app is not using the bundled Compose database."),
            ("db", "POSTGRES_DB", "other_database",
             "The deployed db does not match the configured Compose database."),
        ]:
            drift.write_text(f"services:\n  {service}:\n    environment:\n      {key}: {json.dumps(value)}\n")
            execute(["docker", "compose", *options(source), "-f", str(drift),
                     "up", "--no-start", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", service],
                    environment=environment)
            recovery("backup", source, rejected, diagnostic)
            require(not rejected.exists(), "Database drift refusal left a backup directory behind")
            if service == "db":
                compose(source, "up", "-d", "--wait", "db")
            else:
                compose(source, "up", "--no-start", "--no-deps", "--force-recreate", "--no-build", "--pull", "never", "app")
        require(sql(source, HISTORY) == original, "Recreating the disposable services changed source history")
        print("Backup refused deployed app or database drift before writing", flush=True)

        phase = "rejecting missing, malformed, unsupported and modified backups"
        for name, content, error in [
            ("missing-manifest", None, "The backup is missing database.dump or manifest."),
            ("missing-archive", manifest_bytes, "The backup is missing database.dump or manifest."),
            ("malformed", b"{not valid json\n", "Invalid backup manifest."),
            ("unsupported", f"unsupported-format {digest}\n".encode(), "Unsupported backup format."),
            ("modified", manifest_bytes, "Backup checksum does not match database.dump."),
        ]:
            directory = scratch / name
            directory.mkdir()
            if name != "missing-archive":
                shutil.copyfile(archive, directory / "database.dump")
            if content is not None:
                (directory / "manifest").write_bytes(content)
            if name == "modified":
                with (directory / "database.dump").open("ab") as changed:
                    changed.write(b"changed fixture bytes")
            recovery("restore", target, directory, error)

        phase = "rejecting a checksum-valid archive containing transient sign-in data"
        transient = scratch / "transient-credentials"
        transient.mkdir()
        transient_dump = transient / "database.dump"
        transient_dump.write_bytes(compose(source, "exec", "-T", "--user", "postgres", "db",
                                          "pg_dump", "--format=custom", "-U", "portable", "-d", "portable"))
        contents = compose(source, "exec", "-T", "db", "pg_restore", "--list", data=transient_dump.read_bytes())
        # The sign-in tables the pinned historical release has; later releases add more.
        for table in ["sessions", "access_codes", "oidc_login_attempts"]:
            require(f"TABLE DATA public {table} ".encode() in contents,
                    f"Expected transient TABLE DATA entry for {table} in the test fixture")
        (transient / "manifest").write_text(f"{FORMAT} {sha256_file(transient_dump)}\n")
        recovery("restore", target, transient, "Backup contains transient sign-in data.")
        require(sql(target, "SELECT to_regclass('public.sessions') IS NULL AND "
                            "to_regclass('public.access_codes') IS NULL AND "
                            "to_regclass('public.oidc_login_attempts') IS NULL AND "
                            "to_regclass('public._sqlx_migrations') IS NULL;") == "t",
                "The transient-data refusal left database objects behind")
        print("Restore rejected a checksum-valid archive with transient TABLE DATA entries", flush=True)

        phase = "rolling back a checksum-valid archive with invalid row data"
        sql(source, """
CREATE FUNCTION public.recovery_guard(integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true';
CREATE TABLE public.recovery_abort_fixture (value integer CHECK (public.recovery_guard(value)));
INSERT INTO public.recovery_abort_fixture VALUES (1);
CREATE OR REPLACE FUNCTION public.recovery_guard(integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT false';
""")
        conflicting = scratch / "constraint-failure"
        recovery("backup", source, conflicting)
        recovery("restore", target, conflicting, "violates check constraint")
        require(sql(target, "SELECT to_regclass('public.recovery_abort_fixture') IS NULL AND "
                            "to_regprocedure('public.recovery_guard(integer)') IS NULL AND "
                            "to_regclass('public._sqlx_migrations') IS NULL;") == "t",
                "A failed restore left tables, functions or migration history behind")
        print("Rejected invalid backups; checksum-valid COPY failure rolled back schema and data", flush=True)

        phase = "restoring legacy history and protecting a nonempty target"
        recovery("restore", target, backup)
        require(sql(target, HISTORY) == original, "Historical data changed during restore")
        require(sql(target, AUTH_ROWS) == "0|0|0|1", "Restore copied transient authentication or lost the policy")
        recovery("restore", target, backup, "Restore requires an empty database.")
        require(sql(target, HISTORY) == original, "Restore refusal changed the target data")
        print("Restored historical evidence, timestamps, grants, audit trail and policy; transient credentials excluded", flush=True)

        phase = "starting the upgraded app without an explicit authentication mode"
        if not image:
            compose(target, "build", "app")
        compose(target, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "app")
        app_container = compose(target, "ps", "-aq", "app").decode().strip()
        wait_for(lambda: execute(["docker", "inspect", "--format", "{{.State.Status}}", app_container]).strip() == b"exited",
                 "App did not refuse implicit preview on the restored OIDC policy")
        app_log = compose(target, "logs", "--no-color", "app")
        require(b"explicit authentication mode is required on a database configured for OIDC" in app_log,
                "App did not report the restored OIDC policy as the reason for refusing startup")
        expected_versions = ",".join(str(int(path.name.split("_", 1)[0]))
                                     for path in sorted(Path("apps/api/migrations").glob("*.sql")))
        require(sql(target, "SELECT string_agg(version::text, ',' ORDER BY version) FROM _sqlx_migrations WHERE success;")
                == expected_versions, "Current app did not apply the remaining migrations to the restored database")
        require(sql(target, "SELECT generation FROM oidc_session_policy WHERE fingerprint IS NOT NULL;") == "5",
                "Implicit preview attempt should not replace the restored OIDC policy")

        phase = "starting the upgraded app in explicit preview mode"
        environment["OPEN_COMPLIANCE_RECOVERY_FIXTURE_MODE"] = "preview"
        compose(target, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "--force-recreate", "app")
        wait_for(lambda: request("/api/health")[0] == 200, "Explicit preview app did not become healthy")
        require(sql(target, "SELECT generation FROM oidc_session_policy WHERE fingerprint IS NULL;") == "6",
                "Explicit preview did not advance the restored policy")
        recovery("restore", target, backup, "Stop the app service before restoring")
        require(request("/api/check-summaries", headers={"Cookie": f"oc_loopback_session={OLD_SESSION}"})[0] == 401,
                "A historical preview session regained access")
        require(request("/api/session", method="POST", data={"code": OLD_CODE})[0] == 401,
                "A historical preview access code regained access")
        print("Upgraded historical migrations, retained OIDC mode protection and rejected historical credentials", flush=True)

        phase = "verifying restored database starts with collection paused and drill mode is permanent"
        identity_before = json.loads(compose(target, "exec", "-T", "app", "open-compliance-api", "instance-identity").decode())
        require(identity_before["mode"] == "unconfirmed"
                and identity_before["collectionPaused"] is True
                and identity_before.get("restoredFromBackupAt") is not None,
                f"Restored installation did not start paused: {identity_before}")
        confirmed_drill = json.loads(compose(target, "exec", "-T", "app", "open-compliance-api", "confirm-instance", "drill").decode())
        require(confirmed_drill["mode"] == "drill" and confirmed_drill["collectionPaused"] is True,
                f"Drill confirmation did not keep collection paused: {confirmed_drill}")
        refused_prod = subprocess.run(
            ["docker", "compose", *options(target), "exec", "-T", "app",
             "open-compliance-api", "confirm-instance", "production"],
            env=environment, capture_output=True)
        require(refused_prod.returncode != 0,
                "Confirming production after drill confirmation unexpectedly succeeded")
        identity_after_drill = json.loads(compose(target, "exec", "-T", "app", "open-compliance-api", "instance-identity").decode())
        require(identity_after_drill["mode"] == "drill" and identity_after_drill["collectionPaused"] is True,
                f"Refused production confirmation altered drill state: {identity_after_drill}")
        print("Restored database started paused, confirmed drill permanently, and refused later production confirmation", flush=True)

        phase = "verifying restored operator and reviewer access"
        code = compose(target, "exec", "-T", "app", "open-compliance-api", "issue-access", WORKSPACE, "owner", "operator").decode().strip()
        require(len(code) == 64 and all(c in "0123456789abcdef" for c in code), "Operator CLI did not issue a fixture code")
        operator = sign_in(code)
        status, body = request("/api/check-summaries", cookie_jar=operator)
        require(status == 200, "Operator could not read restored checks")
        evidence = json.loads(body)
        require({entry["id"] for entry in evidence["checks"]} == {check, "private-check"}, "Restored check scope drifted")
        status, body = request(f"/api/checks/{check}", cookie_jar=operator)
        require(status == 200, "Operator could not read the restored check")
        restored = json.loads(body)["check"]
        require(restored["checkedAt"] == CHECKED_AT and restored["observations"][0]["recordedAt"] == REVIEWED_AT,
                "Upgraded API lost historical timestamp precision")

        reviewer_code = secrets.token_hex(32)
        # Do not re-grant the check. Give the restored reviewer a fresh code only.
        sql(target, "INSERT INTO access_codes (digest, workspace_id, member_id) VALUES "
                    f"(decode('{token_digest(reviewer_code)}', 'hex'), '{WORKSPACE}', 'reviewer');")
        reviewer = sign_in(reviewer_code)
        status, body = request("/api/check-summaries", cookie_jar=reviewer)
        require(status == 200 and [entry["id"] for entry in json.loads(body)["checks"]] == [check],
                "Restored reviewer grant did not preserve access scope")
        status, archive_bytes = request(f"/api/checks/{check}/bundle", method="POST", data={"workspaceId": WORKSPACE}, cookie_jar=reviewer)
        require(status == 200, f"Restored reviewer could not export the granted bundle (HTTP {status})")
        require(request("/api/checks/private-check/bundle", method="POST", data={"workspaceId": WORKSPACE}, cookie_jar=reviewer)[0] == 404,
                "Reviewer could export an ungranted check")

        phase = "replaying restored evidence in an offline container"
        bundle = scratch / "restored.tar"
        bundle.write_bytes(archive_bytes)
        bundle.chmod(0o644)
        image_id = execute(["docker", "inspect", "--type", "container", "--format", "{{.Image}}",
                            compose(target, "ps", "-q", "app").decode().strip()]).decode().strip()
        proof = json.loads(execute(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                                    "--mount", f"type=bind,source={bundle},target=/bundle.tar,readonly",
                                    image_id, "verify-bundle", "/bundle.tar"]))
        require(proof["checkId"] == check and proof["recordedOutcome"] == proof["outcome"] == "passed"
                and proof["source"]["repository"] == REPOSITORY and proof["source"]["pullRequest"] == 77,
                "Recovered evidence did not replay to the original result and provenance")
        print("Restored reviewer grant, export and database-free offline replay passed", flush=True)

        phase = "verifying external PostgreSQL overlay backup and restore (deploy/compose/external-postgres.yaml)"
        pg_image = "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
        ext_network = prefix + "-ext-net"
        ext_pg = prefix + "-ext-pg"
        ext_target = prefix + "-ext-target"
        ext_secret_pw = "ext-recovery-pass-" + secrets.token_hex(8)
        execute(["docker", "network", "create", ext_network])
        ext_cleanup["networks"].append(ext_network)
        execute(["docker", "run", "-d", "--name", ext_pg, "--network", ext_network,
                 "-e", "POSTGRES_USER=extuser",
                 "-e", f"POSTGRES_PASSWORD={ext_secret_pw}",
                 "-e", "POSTGRES_DB=exttarget",
                 pg_image])
        ext_cleanup["containers"].append(ext_pg)
        wait_for(lambda: subprocess.run(
            ["docker", "exec", ext_pg, "pg_isready", "-h", "127.0.0.1", "-U", "extuser", "-d", "exttarget"],
            capture_output=True).returncode == 0,
            "Disposable external PostgreSQL container did not become ready")
        ext_url_file = scratch / "ext-db-url"
        ext_url_file.write_text(f"postgres://extuser:{ext_secret_pw}@{ext_pg}:5432/exttarget\n")
        # Readable by container UID 10001 (Dockerfile USER 10001:10001) inside the 0700 scratch dir.
        ext_url_file.chmod(0o644)
        ext_override = scratch / "ext-override.yaml"
        ext_override.write_text(f"""services:
  app:
    image: {json.dumps(image_id)}
    build: !reset null
    environment:
      APP_ORIGIN: {json.dumps(origin)}
      OPEN_COMPLIANCE_AUTH_MODE: preview
    networks:
      - frontend
      - ext_pg
networks:
  ext_pg:
    external: true
    name: {json.dumps(ext_network)}
""")
        ext_env = {**environment, "OPEN_COMPLIANCE_DATABASE_URL_FILE": str(ext_url_file)}
        ext_opts = ["--env-file", "/dev/null", "-p", ext_target, "-f", "compose.yaml",
                    "-f", "deploy/compose/external-postgres.yaml", "-f", str(ext_override)]
        ext_cleanup["projects"].append((ext_opts, ext_env))
        execute(["scripts/workspace-recovery.sh", "restore", str(backup), *ext_opts], environment=ext_env)
        ext_id = json.loads(execute(
            ["docker", "compose", *ext_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "instance-identity"], environment=ext_env).decode())
        require(ext_id["mode"] == "unconfirmed" and ext_id["collectionPaused"] is True,
                f"External PostgreSQL restore did not start paused: {ext_id}")
        ext_confirmed = json.loads(execute(
            ["docker", "compose", *ext_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "confirm-instance", "production"], environment=ext_env).decode())
        require(ext_confirmed["mode"] == "production" and ext_confirmed["collectionPaused"] is False,
                f"External PostgreSQL confirm-instance production failed: {ext_confirmed}")
        ext_verify_res = subprocess.run(
            ["docker", "compose", *ext_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "verify-recovery"], env=ext_env, capture_output=True)
        require(ext_verify_res.returncode == 0,
                f"External PostgreSQL verify-recovery failed (exit {ext_verify_res.returncode})")
        ext_verify = json.loads(ext_verify_res.stdout.decode())
        require(ext_verify == {"database": "current", "transientSignIn": "absent",
                               "privateEvidence": "not_referenced",
                               "encryptionSecret": "not_referenced"},
                f"External PostgreSQL verify-recovery unexpected: {ext_verify}")
        require("WARNING:" not in ext_verify_res.stderr.decode(errors="replace"),
                f"External PostgreSQL verify-recovery unexpectedly warned: {ext_verify_res.stderr.decode(errors='replace')}")
        ext_backup = scratch / "ext-backup"
        execute(["scripts/workspace-recovery.sh", "backup", str(ext_backup), *ext_opts], environment=ext_env)
        ext_manifest_text = (ext_backup / "manifest").read_text()
        require(ext_secret_pw not in ext_manifest_text, "External PG manifest leaked DB password")
        ext_manifest = json.loads(ext_manifest_text)
        require(ext_manifest["format"] == "open-compliance-postgres-v3"
                and ext_manifest["databaseDigest"] == sha256_file(ext_backup / "database.dump")
                and any(ref.get("name") == "open_compliance_database_url"
                        for ref in ext_manifest.get("secretReferences", [])),
                f"External PG backup manifest missing expected secret reference: {ext_manifest}")
        print("External PostgreSQL overlay restore, pause confirmation, and backup passed", flush=True)

        phase = "verifying zero outbound requests against a synthetic source in Compose until confirmation"
        with socket.socket() as synth_reservation:
            synth_reservation.bind(("127.0.0.1", 0))
            synth_port = synth_reservation.getsockname()[1]
        synth_origin = f"http://127.0.0.1:{synth_port}"
        synth_target = prefix + "-synth-target"
        synth_dir = scratch / "synth-source"
        synth_dir.mkdir(mode=0o755)
        synth_log = synth_dir / "requests.log"
        synth_log.write_text("")
        synth_log.chmod(0o666)
        synth_handler = synth_dir / "handler.sh"
        synth_handler.write_text(r"""#!/bin/sh
IFS= read -r req_line || exit 0
req_line=$(printf '%s' "$req_line" | tr -d '\r')
printf '%s\n' "$req_line" >> /synth/requests.log
cl=0
while IFS= read -r hdr; do
    hdr=$(printf '%s' "$hdr" | tr -d '\r')
    [ -z "$hdr" ] && break
    case "$hdr" in
        [Cc][Oo][Nn][Tt][Ee][Nn][Tt]-[Ll][Ee][Nn][Gg][Tt][Hh]:*)
            cl=$(printf '%s' "${hdr#*:}" | tr -dc '0-9')
            [ -z "$cl" ] && cl=0
            ;;
    esac
done
if [ "$cl" -gt 0 ]; then
    dd bs=1 count="$cl" >/dev/null 2>&1 || true
fi
body='{"model":"synthetic-model","choices":[{"message":{"content":"ok"}}]}'
printf 'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: %s\r\nConnection: close\r\n\r\n%s' "${#body}" "$body"
""")
        synth_handler.chmod(0o755)
        synth_webhook_secret = scratch / "synth-webhook-secret"
        synth_webhook_secret.write_text(secrets.token_hex(32) + "\n")
        # Readable by container UID 10001 inside the private 0700 scratch directory.
        synth_webhook_secret.chmod(0o644)
        synth_override = scratch / "synth-override.yaml"
        # Share the synthetic_source network namespace with app (Compose network_mode: service:...)
        # so app reaches db:5432 on backend, publishes its loopback port on frontend, and reaches
        # the synthetic HTTP source on loopback 127.0.0.1:18080 without external images or TLS setup.
        # Docs: https://docs.docker.com/reference/compose-file/services/#network_mode
        synth_override.write_text(f"""services:
  synthetic_source:
    image: {json.dumps(pg_image)}
    entrypoint: ["nc", "-lk", "-p", "18080", "-e", "/synth/handler.sh"]
    ports:
      - "127.0.0.1:{synth_port}:3000"
    networks:
      - frontend
      - backend
    volumes:
      - type: bind
        source: {json.dumps(str(synth_dir))}
        target: /synth
  app:
    image: {json.dumps(image_id)}
    build: !reset null
    networks: !reset {{}}
    network_mode: "service:synthetic_source"
    ports: !reset []
    environment: !override
      APP_ORIGIN: {json.dumps(synth_origin)}
      DATABASE_URL: postgres://portable:{pg_password}@db:5432/portable
      OPEN_COMPLIANCE_AUTH_MODE: preview
      OPEN_COMPLIANCE_WEBHOOK_URL: "http://127.0.0.1:18080/webhook"
      OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE: /run/secrets/synthetic_webhook_secret
      OPEN_COMPLIANCE_DRAFT_MODEL_URL: "http://127.0.0.1:18080/v1"
      OPEN_COMPLIANCE_DRAFT_MODEL: synthetic-model
      OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN: synthetic-token
    secrets:
      - synthetic_webhook_secret
secrets:
  synthetic_webhook_secret:
    file: {json.dumps(str(synth_webhook_secret))}
""")
        synth_env = environment.copy()
        synth_opts = ["--env-file", "/dev/null", "-p", synth_target, "-f", "compose.yaml",
                      "-f", str(synth_override)]
        ext_cleanup["projects"].append((synth_opts, synth_env))

        def synth_compose(*args, data=None):
            return execute(["docker", "compose", *synth_opts, *args], data, synth_env)

        def synth_sql(statement):
            return synth_compose(
                "exec", "-T", "--user", "postgres", "db", "psql", "-X", "-qAt", "-1",
                "-U", "portable", "-d", "portable", "-v", "ON_ERROR_STOP=1", "-f", "-",
                data=statement.encode(),
            ).decode().strip()

        def synth_request(path, *, method="GET", data=None, cookie_jar=None):
            jar = cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar()
            client = build_opener(ProxyHandler({}), HTTPCookieProcessor(jar))
            req_headers = {"Origin": synth_origin}
            if data is not None:
                req_headers["Content-Type"] = "application/json"
                data = json.dumps(data).encode()
            req = Request(synth_origin + path, data=data, headers=req_headers, method=method)
            try:
                resp = client.open(req, timeout=5)
            except HTTPError as err:
                resp = err
            with resp:
                return resp.status, resp.read()

        synth_compose("up", "-d", "--wait", "db")
        execute(["scripts/workspace-recovery.sh", "restore", str(ext_backup), *synth_opts],
                environment=synth_env)
        # Seed a due pending webhook delivery and an insufficient_evidence check before app starts so
        # startup background ticks and interactive collecting routes would hit the synthetic source
        # immediately if the restored install were not paused.
        synth_sql(f"""
INSERT INTO notification_deliveries
    (workspace_id, event, channel, recipient_member_id, dedupe_key, message, status, next_attempt_at)
VALUES
    ('{WORKSPACE}', 'test', 'webhook', 'owner', 'recovery-synth-due', '{{"event":"test"}}'::jsonb,
     'pending', statement_timestamp() - interval '1 minute');
INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
VALUES
    ('{WORKSPACE}', 'synth-draft-check', 'Synthetic insufficient check', 'Draft fixture',
     '{REPOSITORY}', '{CHECKED_AT}', 'insufficient_evidence', 'github.change-approval@1');
""")
        synth_compose("up", "-d", "--no-deps", "--no-build", "--pull", "never", "synthetic_source")
        wait_for(
            lambda: subprocess.run(
                ["docker", "compose", *synth_opts, "exec", "-T", "synthetic_source",
                 "nc", "-z", "127.0.0.1", "18080"],
                env=synth_env, capture_output=True,
            ).returncode == 0,
            "Synthetic HTTP source did not start listening",
        )
        synth_compose("up", "-d", "--no-deps", "--no-build", "--pull", "never", "app")
        wait_for(lambda: synth_request("/api/health")[0] == 200,
                 "Restored synthetic-source app did not become healthy")
        synth_id = json.loads(synth_compose(
            "exec", "-T", "app", "open-compliance-api", "instance-identity").decode())
        require(synth_id["mode"] == "unconfirmed" and synth_id["collectionPaused"] is True,
                f"Restored synthetic-source project did not start paused: {synth_id}")

        synth_code = synth_compose(
            "exec", "-T", "app", "open-compliance-api", "issue-access", WORKSPACE, "owner", "operator"
        ).decode().strip()
        synth_jar = http.cookiejar.CookieJar()
        status, _ = synth_request("/api/session", method="POST", data={"code": synth_code},
                                  cookie_jar=synth_jar)
        require(status == 204, f"Synthetic-source operator sign-in failed (HTTP {status})")

        status, body = synth_request("/api/notifications/test", method="POST", cookie_jar=synth_jar)
        require(status == 409 and json.loads(body).get("error") == "collection_paused",
                f"Expected 409 collection_paused for /api/notifications/test while paused, got {status}: {body}")
        status, review_body = synth_request("/api/checks/synth-draft-check/review",
                                            cookie_jar=synth_jar)
        require(status == 200, f"Could not read review digest for synth-draft-check (HTTP {status})")
        review_digest = json.loads(review_body)["evidenceRevisionDigest"]
        status, body = synth_request(
            "/api/checks/synth-draft-check/drafts",
            method="POST",
            data={
                "workspaceId": WORKSPACE,
                "memberId": "owner",
                "requestId": "synth-draft-paused",
                "evidenceRevisionDigest": review_digest,
            },
            cookie_jar=synth_jar,
        )
        require(status == 409 and json.loads(body).get("error") == "collection_paused",
                f"Expected 409 collection_paused for /api/checks/{{id}}/drafts while paused, got {status}: {body}")

        time.sleep(2)
        require(synth_log.read_text().strip() == "",
                f"Synthetic source received outbound requests before confirmation: {synth_log.read_text()!r}")

        synth_confirmed = json.loads(synth_compose(
            "exec", "-T", "app", "open-compliance-api", "confirm-instance", "production").decode())
        require(synth_confirmed["mode"] == "production" and synth_confirmed["collectionPaused"] is False,
                f"Confirming synthetic-source project as production failed: {synth_confirmed}")
        status, _ = synth_request("/api/notifications/test", method="POST", cookie_jar=synth_jar)
        require(status == 202, f"Expected 202 for /api/notifications/test after confirmation, got {status}")
        wait_for(
            lambda: "POST /webhook" in synth_log.read_text(),
            "Synthetic source did not receive outbound delivery after production confirmation",
        )
        print("Restored Compose project kept synthetic source request log empty until production confirmation", flush=True)
    finally:
        for ext_opts, ext_env in reversed(ext_cleanup["projects"]):
            subprocess.run(["docker", "compose", *ext_opts, "down", "--volumes"],
                           env=ext_env, capture_output=True)
        for container in reversed(ext_cleanup["containers"]):
            subprocess.run(["docker", "rm", "-f", "-v", container], capture_output=True)
        for network in reversed(ext_cleanup["networks"]):
            subprocess.run(["docker", "network", "rm", network], capture_output=True)
        for project in reversed(owned):
            if project not in (source, target):
                continue
            result = subprocess.run(["docker", "compose", *options(project), "down", "--volumes"],
                                    env=environment, capture_output=True)
            if result.returncode:
                print(f"Could not clean up the owned fixture project {project}", file=sys.stderr)
                if sys.exc_info()[0] is None:
                    raise TestFailure("Owned project cleanup failed")


phase = "setting up the recovery harness"
try:
    with tempfile.TemporaryDirectory(prefix="open-compliance-recovery-test.", dir="/tmp") as directory:
        run(Path(directory))
except TestFailure as error:
    print(f"Recovery test failed during {phase}. {error}", file=sys.stderr)
    raise SystemExit(1)
PY
