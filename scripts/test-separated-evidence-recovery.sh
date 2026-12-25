#!/usr/bin/env sh
set +x
set -eu
umask 077
cd "$(dirname "$0")/.."
exec python3 - <<'PY'
import base64
import hashlib
import http.cookiejar
import io
import json
import os
import re
import secrets
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

WORKSPACE = "approval-example"
REPOSITORY = "1lker/opencompliance"
EVIDENCE_DIRECTORY = "/var/lib/open-compliance/evidence"
FORMAT = "open-compliance-postgres-evidence-v2"
FIXTURES = {720: "passed", 712: "failed", 532: "insufficient_evidence"}


class TestFailure(Exception):
    pass


def require(condition, message):
    if not condition:
        raise TestFailure(message)


def run_subprocess(args, data=None, environment=None):
    with subprocess.Popen(
        args,
        stdin=subprocess.PIPE if data is not None else None,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        start_new_session=True,
    ) as proc:
        try:
            stdout, stderr = proc.communicate(input=data)
        except BaseException:
            try:
                os.killpg(proc.pid, signal.SIGTERM)
            except ProcessLookupError:
                pass
            try:
                proc.communicate(timeout=5)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                proc.communicate()
            raise
        return proc.returncode, stdout, stderr


def execute_output(args, data=None, environment=None):
    returncode, stdout, stderr = run_subprocess(args, data=data, environment=environment)
    require(returncode == 0, f"{args[0]} failed during {phase} (exit {returncode})")
    return stdout, stderr


def execute(args, data=None, environment=None):
    return execute_output(args, data, environment)[0]


def sha256_file(path):
    checksum = hashlib.sha256()
    with path.open("rb") as stream:
        for chunk in iter(lambda: stream.read(64 * 1024), b""):
            checksum.update(chunk)
    return checksum.hexdigest()


def run(scratch):
    global phase
    prefix = "open-compliance-evidence-recovery-test-" + secrets.token_hex(5)
    source, target = prefix + "-source", prefix + "-target"
    with socket.socket() as first, socket.socket() as second:
        first.bind(("127.0.0.1", 0))
        second.bind(("127.0.0.1", 0))
        ports = {source: first.getsockname()[1], target: second.getsockname()[1]}
    image = os.environ.get("OPEN_COMPLIANCE_SEPARATED_EVIDENCE_TEST_IMAGE")
    image_override = scratch / "image.yaml"
    wrong_volume_override = scratch / "wrong-evidence-volume.yaml"
    wrong_volume_name = target + "_wrong-evidence-data"
    encryption_secret_value = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
    encryption_secret_file = scratch / "encryption-secret"
    encryption_secret_file.write_text(encryption_secret_value + "\n")
    # Readable by container UID 10001 (Dockerfile USER 10001:10001) inside the 0700 scratch dir.
    encryption_secret_file.chmod(0o644)
    owned = []
    ext_cleanup = {"projects": [], "containers": [], "networks": []}

    def environment(project):
        return {
            **os.environ,
            "OPEN_COMPLIANCE_PORT": str(ports[project]),
            "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE": str(encryption_secret_file),
        }

    def options(project):
        flags = ["--env-file", "/dev/null", "-p", project, "-f", "compose.yaml",
                 "-f", "deploy/compose/approval-example.yaml", "-f", "compose.evidence-store.yaml",
                 "-f", "compose.encryption-secret.yaml"]
        if image_override.exists() and (project == target or image):
            flags += ["-f", str(image_override)]
        return flags

    def pin_image(candidate):
        image_override.write_text(f"services:\n  app:\n    image: {json.dumps(candidate)}\n    build: !reset null\n")

    def compose(project, *args, data=None):
        return execute(["docker", "compose", *options(project), *args], data, environment(project))

    def sql(project, statement):
        return compose(project, "exec", "-T", "--user", "postgres", "db", "psql", "-X", "-qAt",
                       "-U", "portable", "-d", "portable", "-v", "ON_ERROR_STOP=1", "-f", "-",
                       data=statement.encode()).decode().strip()

    def recovery(operation, project, directory, diagnostic=None):
        args = ["scripts/workspace-recovery.sh", operation, str(directory), *options(project)]
        if diagnostic is None:
            execute(args, environment=environment(project))
            return
        returncode, _, stderr = run_subprocess(args, environment=environment(project))
        require(returncode != 0, f"{operation} unexpectedly succeeded during {phase}")
        require(re.search(diagnostic, stderr.decode(errors="replace"), re.IGNORECASE),
                f"{operation} did not report the expected evidence archive diagnostic during {phase}")

    def verify_recovery(project, expected, exit_code, expect_warning=False):
        returncode, stdout, stderr = run_subprocess(
            ["docker", "compose", *options(project), "run", "--rm", "--no-deps",
             "--pull", "never", "-T", "app", "verify-recovery"],
            environment=environment(project),
        )
        stdout_text = stdout.decode(errors="replace")
        stderr_text = stderr.decode(errors="replace")
        require(encryption_secret_value not in stdout_text and encryption_secret_value not in stderr_text,
                f"Recovery verification leaked encryption secret during {phase}")
        require(returncode == exit_code, f"Unexpected recovery verification exit during {phase}")
        require(json.loads(stdout_text) == expected, f"Unexpected recovery verification report during {phase}: {stdout_text}")
        if expect_warning:
            require("WARNING:" in stderr_text and "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE" in stderr_text,
                    f"Expected encryption secret warning on stderr during {phase}, got: {stderr_text}")
        else:
            require("WARNING:" not in stderr_text,
                    f"Unexpected encryption secret warning on stderr during {phase}: {stderr_text}")

    def request(project, path, *, data=None, cookie_jar=None):
        origin = f"http://127.0.0.1:{ports[project]}"
        jar = cookie_jar if cookie_jar is not None else http.cookiejar.CookieJar()
        opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(jar))
        headers = {"Origin": origin}
        body = None
        if data is not None:
            headers["Content-Type"] = "application/json"
            body = json.dumps(data).encode()
        try:
            response = opener.open(Request(origin + path, data=body, headers=headers), timeout=5)
        except HTTPError as error:
            response = error
        with response:
            return response.status, response.read()

    def raw_request(project, path, *, body=None, content_type=None, cookie_jar=None):
        origin = f"http://127.0.0.1:{ports[project]}"
        opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(cookie_jar))
        headers = {"Origin": origin}
        if content_type is not None:
            headers["Content-Type"] = content_type
        try:
            response = opener.open(Request(origin + path, data=body, headers=headers), timeout=5)
        except HTTPError as error:
            response = error
        with response:
            # Header names are case-insensitive; the server sends them in lower case.
            return response.status, response.read(), response.headers

    def document_fixture(project, operator):
        versions = [b"Synthetic access review, version one\n", b"Synthetic access review, version two\n"]
        query = {"workspaceId": WORKSPACE, "memberId": "bundle-owner", "fileName": "access-review.txt"}
        path = "/api/documents"
        for number, content in enumerate(versions, 1):
            fields = {**query, "requestId": f"recovery-document-{number}",
                      "sha256": "sha256:" + hashlib.sha256(content).hexdigest()}
            if number == 1:
                fields.update({"title": "Access review", "classification": "internal",
                               "ownerMemberId": "bundle-owner"})
            status, body, _ = raw_request(project, f"{path}?{urlencode(fields)}", body=content,
                                          content_type="text/plain", cookie_jar=operator)
            require(status == 201, f"Document upload failed (HTTP {status})")
            if number == 1:
                path = f"/api/documents/{json.loads(body)['document']['id']}/versions"
        return path.removesuffix("/versions"), versions

    def require_documents(project, operator, document_path, versions):
        for number, content in enumerate(versions, 1):
            status, body, headers = raw_request(project, f"{document_path}/versions/{number}/download",
                                                cookie_jar=operator)
            require(status == 200 and hashlib.sha256(body).digest() == hashlib.sha256(content).digest(),
                    f"Restored document version {number} does not match its hash")
            require(headers.get("Content-Disposition", "").startswith("attachment;"),
                    "Restored document download is not an attachment")

    def wait_for_app(project):
        for _ in range(80):
            try:
                if request(project, "/api/health")[0] == 200:
                    return
            except (OSError, URLError):
                pass
            time.sleep(0.5)
        raise TestFailure("The disposable app did not become healthy")

    def issue_access(project, workspace, member, role, *grants):
        code = compose(project, "exec", "-T", "app", "open-compliance-api", "issue-access",
                       workspace, member, role, *grants).decode().strip()
        require(re.fullmatch(r"[0-9a-f]{64}", code), "Expected exactly one disposable access code")
        return code

    def sign_in(project, code):
        jar = http.cookiejar.CookieJar()
        status, _ = request(project, "/api/session", data={"code": code}, cookie_jar=jar)
        require(status == 204, f"Disposable access code did not sign in (HTTP {status})")
        return jar

    def checks(project, jar):
        status, payload = request(project, "/api/check-summaries", cookie_jar=jar)
        require(status == 200, f"Signed-in evidence read failed (HTTP {status})")
        return json.loads(payload)["checks"]

    def bundle(project, jar, check, workspace=WORKSPACE):
        return request(project, f"/api/checks/{check}/bundle", data={"workspaceId": workspace}, cookie_jar=jar)

    def as_handed_off_feedback(event):
        return {key: value for key, value in event.items() if key != "author"}

    def unpack_signed_handoff(package_bytes, verifier_image, label, expected_fingerprint=None):
        package_path = scratch / f"handoff-{label}.zip"
        package_path.write_bytes(package_bytes)
        package_path.chmod(0o644)
        verify_args = ["verify-handoff", "/handoff.zip"]
        if expected_fingerprint is not None:
            verify_args.extend(["--fingerprint", expected_fingerprint])
        execute(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                 "--mount", f"type=bind,source={package_path},target=/handoff.zip,readonly",
                 verifier_image, *verify_args])
        with zipfile.ZipFile(io.BytesIO(package_bytes), "r") as package:
            manifest_doc = json.loads(package.read("manifest.json"))
            handoff_bytes = package.read("handoff.json")
        return manifest_doc, handoff_bytes, json.loads(handoff_bytes)

    def audit_handoff_fixture(project, operator, check, verifier_image):
        owner = {"workspaceId": WORKSPACE, "memberId": "bundle-owner"}
        actor = {"workspaceId": WORKSPACE, "memberId": "audit-reviewer"}
        auditor = sign_in(project, issue_access(project, WORKSPACE, actor["memberId"], "reviewer"))
        tester = sign_in(project, issue_access(project, WORKSPACE, "audit-tester", "tester"))

        def json_request(path, jar, data=None, expected=200):
            status, response = request(project, path, data=data, cookie_jar=jar)
            require(status == expected, f"Audit recovery fixture request failed (HTTP {status})")
            return json.loads(response)

        revision = json_request(f"/api/checks/{check}/review", operator)["evidenceRevisionDigest"]
        finding = json_request("/api/external-findings", operator, {
            **owner, "requestId": "recovery-finding", "title": "Synthetic audit finding",
            "scope": "Backup and restore fixture", "testerMemberId": "audit-tester",
            "remediationOwnerMemberId": owner["memberId"],
        }, 201)
        upload = urlencode({"workspaceId": WORKSPACE, "memberId": "audit-tester",
                            "requestId": "recovery-report-file", "fileName": "penetration-test.pdf"})
        status, body, _ = raw_request(project, f"/api/external-findings/{finding['id']}/report-files?{upload}",
                                      body=b"%PDF-1.7 Synthetic penetration test report\n",
                                      content_type="application/pdf", cookie_jar=tester)
        require(status == 201, f"Report file upload failed (HTTP {status})")
        documents = [{"reportFileId": json.loads(body)["id"]},
                     {"documentReference": "fixture-2.pdf", "documentDigest": f"sha256:{'2' * 64}"}]
        reports = []
        for number, outcome in [(1, "finding_confirmed"), (2, "resolved")]:
            reports.append(json_request(f"/api/external-findings/{finding['id']}/reports", tester, {
                "workspaceId": WORKSPACE, "memberId": "audit-tester", "requestId": f"recovery-report-{number}",
                "assessedOn": f"2026-11-2{number}", "outcome": outcome, "summary": "Synthetic report record",
                **documents[number - 1],
            }, 201))
        selection = {"kind": "report", "findingId": finding["id"], "reportId": reports[0]["id"]}
        access_starts = datetime.now(timezone.utc).date()
        engagement = json_request("/api/audit-engagements", operator, {
            **owner, "requestId": "recovery-engagement", "title": "Recovery audit",
            "reviewerMemberId": actor["memberId"], "periodFrom": "2026-01-01", "periodUntil": "2027-01-01",
            "accessStartsOn": access_starts.isoformat(),
            "accessEndsOn": (access_starts + timedelta(days=30)).isoformat(),
            "selections": [{"kind": "check", "checkId": check, "evidenceRevisionDigest": revision}, selection],
        }, 201)
        path = f"/api/audit-engagements/{engagement['id']}"
        json_request(f"{path}/release", operator, owner)
        follow_up = json_request(f"{path}/feedback", auditor, {
            **actor, "requestId": "recovery-follow-up", "action": "follow_up",
            "selection": selection, "prompt": "Confirm the report reference.",
        }, 201)
        reply = json_request(f"{path}/feedback", operator, {
            **owner, "requestId": "recovery-response", "action": "response",
            "followUpId": follow_up["id"], "note": "Confirmed against the source report.",
        }, 201)
        resolution = json_request(f"{path}/feedback", auditor, {
            **actor, "requestId": "recovery-resolution", "action": "resolution", "followUpId": follow_up["id"],
        }, 201)
        status, handoff_zip = request(project, f"{path}/export", data=actor, cookie_jar=auditor)
        require(status == 200, f"Source handoff export failed (HTTP {status})")
        source_manifest, source_handoff_bytes, contents = unpack_signed_handoff(
            handoff_zip, verifier_image, "source")
        source_fingerprint = source_manifest.get("signingKey", {}).get("fingerprint") or ""
        require(bool(source_fingerprint), "Source handoff manifest did not report a signing key fingerprint")
        selected_checks = [(item["checkId"], item["evidenceRevisionDigest"]) for item in contents["checks"]]
        require(selected_checks == [(check, revision)]
                and contents["reports"] == [reports[0]]
                and "active" not in contents["reports"][0].get("recordedBy", {})
                and contents["feedback"] == [as_handed_off_feedback(item) for item in (follow_up, reply, resolution)],
                "Source handoff did not contain exactly the chosen evidence and feedback")
        operator_reports = json_request(f"/api/external-findings/{finding['id']}", operator)["reports"]
        return path, actor, auditor, source_handoff_bytes, source_fingerprint, reports, operator_reports

    def disk_records(project):
        payload = sql(project, """
SELECT jsonb_agg(jsonb_build_object('checkId', check_id, 'digest', artifact_digest, 'inline', record IS NOT NULL)
                 ORDER BY check_id)
FROM github_change_captures WHERE workspace_id = 'approval-example';
""")
        records = json.loads(payload)
        require(isinstance(records, list) and len(records) == len(FIXTURES), "Expected one artifact per seeded capture")
        for entry in records:
            require(entry["inline"] is False and re.fullmatch(r"[0-9a-f]{64}", entry["digest"] or ""),
                    "Seeded capture did not use the separate evidence store")
        return {entry["checkId"]: entry["digest"] for entry in records}

    def object_bytes(project, digest):
        content = compose(project, "exec", "-T", "app", "cat", f"{EVIDENCE_DIRECTORY}/objects/{digest}")
        require(hashlib.sha256(content).hexdigest() == digest, "Evidence object's bytes do not match its stored digest")
        return content

    def app_container(project):
        ids = compose(project, "ps", "-aq", "app").decode().split()
        require(len(ids) == 1, "Expected one disposable app container")
        return ids[0]

    def evidence_volume(project):
        mounts = json.loads(execute(["docker", "inspect", "--format", "{{json .Mounts}}", app_container(project)]))
        names = [mount.get("Name") for mount in mounts
                 if mount["Type"] == "volume" and mount["Destination"] == EVIDENCE_DIRECTORY]
        require(len(names) == 1 and names[0], "Expected a named volume mounted at the private evidence directory")
        return names[0]

    def require_empty_database(project):
        require(sql(project, "SELECT to_regclass('public._sqlx_migrations') IS NULL AND "
                             "to_regclass('public.github_change_captures') IS NULL;") == "t",
                "An invalid evidence archive left database schema behind")

    try:
        phase = "creating isolated Compose projects"
        for project in (source, target):
            require(not compose(project, "ps", "-aq").strip(), "Fixture project already has containers")
            require(not execute(["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={project}"]).strip(),
                    "Fixture project already has volumes")
            owned.append(project)
        if image:
            execute(["docker", "image", "inspect", image])
            pin_image(image)
            compose(source, "up", "-d", "--no-build", "--pull", "never")
        else:
            compose(source, "up", "-d", "--build")
        wait_for_app(source)
        source_volume = evidence_volume(source)
        image_id = execute(["docker", "inspect", "--format", "{{.Image}}", app_container(source)]).decode().strip()
        pin_image(image_id)

        phase = "seeding and reading separate evidence objects"
        operator = sign_in(source, issue_access(source, WORKSPACE, "bundle-owner", "operator"))
        records = disk_records(source)
        titles = {entry["title"]: entry for entry in checks(source, operator)}
        numbers = {}
        for number, outcome in FIXTURES.items():
            entry = titles.get(f"Change approval #{number}", {})
            require(entry.get("status") == outcome and entry.get("id") in records,
                    f"Source fixture #{number} did not reference a physical object")
            numbers[number] = entry["id"]
        originals = {check: object_bytes(source, digest) for check, digest in records.items()}
        issue_access(source, WORKSPACE, "bundle-reviewer", "reviewer", numbers[720])
        (
            audit_path,
            audit_actor,
            source_auditor,
            source_handoff_bytes,
            source_fingerprint,
            source_reports,
            source_operator_reports,
        ) = audit_handoff_fixture(source, operator, numbers[720], image_id)
        document_path, document_versions = document_fixture(source, operator)
        require_documents(source, operator, document_path, document_versions)
        source_checks = {entry["id"] for entry in checks(source, operator)}
        require(set(records) <= source_checks, "The source does not list every check with an evidence object")
        compose(source, "stop", "app")

        # Retention keeps the row of a document it deleted, with the digest of a file that is gone.
        sql(source, f"""
WITH deleted AS (
    INSERT INTO evidence_documents
        (workspace_id, title, classification, owner_member_id, created_by_member_id, request_id)
    VALUES ('{WORKSPACE}', 'Deleted by retention', 'internal', 'bundle-owner', 'bundle-owner', 'recovery-deleted')
    RETURNING id
)
INSERT INTO evidence_document_versions
    (workspace_id, document_id, version, content_digest, size_bytes, content_type, file_name,
     uploaded_by_member_id, request_id, tombstoned_at)
SELECT '{WORKSPACE}', id, 1, repeat('d', 64), 1, 'text/plain', 'deleted.txt', 'bundle-owner',
       'recovery-deleted-file', now()
FROM deleted;
""")

        phase = "writing and checking a V3 split backup"
        backup = scratch / "v3"
        recovery("backup", source, backup)
        database = backup / "database.dump"
        archive = backup / "evidence.tar"
        manifest = backup / "manifest"
        require(database.is_file() and archive.is_file(), "V3 split backup is missing database.dump or evidence.tar")
        manifest_text = manifest.read_text()
        require(encryption_secret_value not in manifest_text,
                "V3 split backup manifest leaked the server encryption secret")
        manifest_doc = json.loads(manifest_text)
        require(manifest_doc.get("format") == "open-compliance-postgres-v3"
                and manifest_doc.get("storageMode") == "external"
                and manifest_doc.get("databaseDigest") == sha256_file(database)
                and manifest_doc.get("evidenceDigest") == sha256_file(archive)
                and bool(manifest_doc.get("backupTakenAt"))
                and isinstance(manifest_doc.get("secretReferences"), list)
                and any(ref.get("kind") == "env" and ref.get("name") == "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE"
                        for ref in manifest_doc.get("secretReferences", []))
                and any(ref.get("kind") == "compose_secret" and ref.get("name") == "encryption_secret"
                        for ref in manifest_doc.get("secretReferences", [])),
                "V3 split manifest did not bind both archive hashes and backup metadata")
        print("V3 split backup bound PostgreSQL, separate evidence archive, and secret references", flush=True)

        phase = "creating a clean target database and evidence volume"
        compose(target, "up", "-d", "--wait", "db")
        compose(target, "up", "--no-start", "--no-deps", "--no-build", "--pull", "never", "app")
        target_volume = evidence_volume(target)
        require(source_volume != target_volume, "Source and target share the same evidence volume")
        verify_recovery(target, {"database": "empty", "transientSignIn": "not_checked",
                                 "privateEvidence": "not_checked",
                                 "encryptionSecret": "not_checked"}, 1)
        require_empty_database(target)

        phase = "rejecting missing and modified V2 evidence archives"
        for case, diagnostic in [
            ("missing", r"The backup is missing evidence\.tar\."),
            ("modified", r"Backup checksum does not match evidence\.tar\."),
        ]:
            bad = scratch / case
            bad.mkdir()
            shutil.copyfile(database, bad / "database.dump")
            shutil.copyfile(manifest, bad / "manifest")
            if case == "modified":
                changed = bad / "evidence.tar"
                shutil.copyfile(archive, changed)
                with changed.open("ab") as output:
                    output.write(b"modified evidence archive fixture")
            recovery("restore", target, bad, diagnostic)
            require_empty_database(target)
        absent = scratch / "absent-referenced-object"
        absent.mkdir()
        shutil.copyfile(database, absent / "database.dump")
        truncated = absent / "evidence.tar"
        omitted = records[numbers[720]]
        omitted_count = 0
        require(archive.stat().st_size <= 2 * 1024 * 1024, "Evidence fixture archive exceeds its test limit")
        with tarfile.open(archive, "r:") as original, tarfile.open(truncated, "w", format=tarfile.USTAR_FORMAT) as edited:
            for member in original:
                if member.name.removeprefix("./") == omitted:
                    omitted_count += 1
                else:
                    require(member.isdir() or (member.isreg() and member.size <= 1024 * 1024),
                            "Unexpected member type or size in evidence fixture archive")
                    edited.addfile(member, original.extractfile(member) if member.isreg() else None)
        require(omitted_count == 1, "Expected to omit exactly one referenced evidence object")
        (absent / "manifest").write_text(f"{FORMAT} {sha256_file(database)} {sha256_file(truncated)}\n")
        recovery("restore", target, absent, r"Private evidence archive is missing a database-referenced object\.")
        require_empty_database(target)
        print("Missing, modified and incomplete evidence archives left PostgreSQL untouched", flush=True)

        phase = "rolling back a failed PostgreSQL restore after staging evidence"
        sql(source, """
CREATE FUNCTION public.evidence_recovery_guard(integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT true';
CREATE TABLE public.evidence_recovery_abort (value integer CHECK (public.evidence_recovery_guard(value)));
INSERT INTO public.evidence_recovery_abort VALUES (1);
CREATE OR REPLACE FUNCTION public.evidence_recovery_guard(integer) RETURNS boolean LANGUAGE sql IMMUTABLE AS 'SELECT false';
""")
        conflicting = scratch / "constraint-failure"
        recovery("backup", source, conflicting)
        recovery("restore", target, conflicting, r"violates check constraint")
        require_empty_database(target)
        staged = execute(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                          "--mount", f"type=volume,source={target_volume},target={EVIDENCE_DIRECTORY},readonly",
                          "--entrypoint", "cat", image_id, f"{EVIDENCE_DIRECTORY}/objects/{records[numbers[720]]}"])
        require(staged == originals[numbers[720]], "PostgreSQL rollback did not leave the expected staged evidence")

        phase = "validating staged evidence without writing to the volume"
        execute(["docker", "run", "--rm", "-i", "--pull", "never", "--network", "none", "--read-only",
                 "--mount", f"type=volume,source={target_volume},target={EVIDENCE_DIRECTORY},readonly",
                 "-e", f"OPEN_COMPLIANCE_EVIDENCE_DIRECTORY={EVIDENCE_DIRECTORY}",
                 image_id, "restore-evidence", sha256_file(archive)], data=archive.read_bytes())
        require_empty_database(target)
        print("Exact archive retry accepted an already-staged read-only volume", flush=True)

        phase = "retrying restore with the same staged evidence in the independent target"
        recovery("restore", target, backup)
        require(disk_records(target) == records, "Restored capture metadata differs from source")
        grant = "SELECT check_id FROM review_grants WHERE workspace_id = 'approval-example' AND member_id = 'bundle-reviewer';"
        require(sql(target, grant) == numbers[720], "Restored review grant did not match the source scope")
        phase = "verifying recovery before the restored app starts"
        ready = {"database": "current", "transientSignIn": "absent", "privateEvidence": "verified",
                 "encryptionSecret": "verified"}
        verify_recovery(target, ready, 0)
        paused_identity = json.loads(compose(target, "run", "--rm", "--no-deps", "--pull", "never", "-T",
                                             "app", "instance-identity").decode())
        require(paused_identity["mode"] == "unconfirmed"
                and paused_identity["collectionPaused"] is True
                and paused_identity.get("restoredFromBackupAt") is not None,
                f"Restored target did not mark collection paused: {paused_identity}")

        phase = "rejecting restored sign-in state without removing it"
        fixture_code = "digest = decode(repeat('ab', 32), 'hex')"
        sql(target, "INSERT INTO access_codes (digest, workspace_id, member_id) VALUES "
                    "(decode(repeat('ab', 32), 'hex'), 'approval-example', 'bundle-reviewer');")
        verify_recovery(target, {**ready, "transientSignIn": "present"}, 1)
        require(sql(target, f"SELECT EXISTS (SELECT FROM access_codes WHERE {fixture_code});") == "t",
                "Recovery verification changed sign-in records")
        sql(target, f"DELETE FROM access_codes WHERE {fixture_code};")

        phase = "rejecting corruption at the original evidence path before startup"
        object_path = f"{EVIDENCE_DIRECTORY}/objects/{records[numbers[720]]}"
        compose(target, "run", "--rm", "--no-deps", "--pull", "never", "-T", "--entrypoint", "sh", "app",
                "-ec", 'printf "\\n" >>"$1"', "sh", object_path)
        verify_recovery(target, {**ready, "privateEvidence": "unverified"}, 1)
        compose(target, "run", "--rm", "--no-deps", "--pull", "never", "-T", "--entrypoint", "sh", "app",
                "-ec", 'cat >"$1"', "sh", object_path, data=originals[numbers[720]])
        verify_recovery(target, ready, 0)
        print("Cold recovery checked exact evidence bytes and refused restored sign-in state", flush=True)
        compose(target, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "app")
        wait_for_app(target)
        for check, digest in records.items():
            require(object_bytes(target, digest) == originals[check], "Resumed evidence object bytes differ from source")
        operator = sign_in(target, issue_access(target, WORKSPACE, "bundle-owner", "operator"))
        require({entry["id"] for entry in checks(target, operator)} == source_checks,
                "Operator scope changed after restore")
        require_documents(target, operator, document_path, document_versions)
        print("Every restored document version downloads and matches its hash", flush=True)

        phase = "verifying restored audit handoff and report scope"
        require(request(target, audit_path, cookie_jar=source_auditor)[0] == 401,
                "The backup restored the old audit reviewer session")
        auditor = sign_in(target, issue_access(target, WORKSPACE, audit_actor["memberId"], "reviewer"))
        status, handoff_zip = request(target, f"{audit_path}/export", data=audit_actor, cookie_jar=auditor)
        require(status == 200, f"Restored handoff export failed (HTTP {status})")
        restored_manifest, restored_handoff_bytes, _ = unpack_signed_handoff(
            handoff_zip, image_id, "restored", expected_fingerprint=source_fingerprint)
        require(restored_manifest.get("signingKey", {}).get("fingerprint") == source_fingerprint,
                "Restored audit handoff was not signed with the restored workspace signing key")
        require(restored_handoff_bytes == source_handoff_bytes,
                "Restored audit handoff differs from the source")
        finding = source_reports[0]["findingId"]
        status, body = request(target, f"/api/external-findings/{finding}", cookie_jar=operator)
        require(status == 200 and {report["id"]: report for report in json.loads(body)["reports"]}
                == {report["id"]: report for report in source_operator_reports},
                "Restored finding lost an original report")
        reports_url = f"{audit_path}/findings/{finding}/reports"
        status, body = request(target, f"{reports_url}/{source_reports[0]['id']}", cookie_jar=auditor)
        require(status == 200 and json.loads(body)["report"] == source_reports[0],
                "Restored auditor cannot read the exact selected report")
        status, body, _ = raw_request(target, f"{reports_url}/{source_reports[0]['id']}/file", cookie_jar=auditor)
        require(status == 200 and "sha256:" + hashlib.sha256(body).hexdigest() == source_reports[0]["file"]["digest"],
                "Restored report file does not match its fingerprint")
        require(request(target, f"{reports_url}/{source_reports[1]['id']}", cookie_jar=auditor)[0] == 404,
                "Restored auditor can read the retained unselected report")
        print("Restored audit handoff matches byte for byte and keeps its report scope", flush=True)

        phase = "replaying restored evidence in separate offline containers"
        for number, outcome in FIXTURES.items():
            check = numbers[number]
            status, body = bundle(target, operator, check)
            require(status == 200, f"Operator could not export restored check #{number} (HTTP {status})")
            local = scratch / f"verified-{number}.tar"
            local.write_bytes(body)
            local.chmod(0o644)
            proof = json.loads(execute(["docker", "run", "--rm", "--pull", "never", "--network", "none", "--read-only",
                                        "--mount", f"type=bind,source={local},target=/bundle.tar,readonly",
                                        image_id, "verify-bundle", "/bundle.tar"]))
            require(proof["checkId"] == check and proof["recordedOutcome"] == proof["outcome"] == outcome
                    and proof["source"] == {"kind": "synthetic_example", "repository": REPOSITORY,
                                            "repositoryId": None, "pullRequest": number, "url": None},
                    f"Restored check #{number} failed offline outcome or provenance comparison")
        print("COPY rollback left PostgreSQL empty; retry reused staged evidence and all three outcomes replayed offline", flush=True)

        phase = "checking restored reviewer and cross-workspace access"
        reviewer_code = secrets.token_hex(32)
        reviewer_digest = hashlib.sha256(reviewer_code.encode()).hexdigest()
        # Reuse the restored grant instead of creating a fresh grant while issuing this code.
        sql(target, f"INSERT INTO access_codes (digest, workspace_id, member_id) VALUES "
                    f"(decode('{reviewer_digest}', 'hex'), 'approval-example', 'bundle-reviewer');")
        reviewer = sign_in(target, reviewer_code)
        require([entry["id"] for entry in checks(target, reviewer)] == [numbers[720]],
                "Restored reviewer did not read exactly the granted evidence")
        require(bundle(target, reviewer, numbers[720])[0] == 200, "Reviewer could not export the restored grant")
        other = sign_in(target, issue_access(target, "bundle-other", "bundle-owner", "operator"))

        phase = "checking missing and corrupt objects after access control"
        private_check = numbers[712]
        object_path = f"{EVIDENCE_DIRECTORY}/objects/{records[private_check]}"
        saved = object_path + ".fixture-saved"
        compose(target, "exec", "-T", "app", "mv", object_path, saved)
        try:
            for corruption in (False, True):
                if corruption:
                    compose(target, "exec", "-T", "app", "sh", "-ec",
                            'umask 077; cat "$2" >"$1"; printf "\\n" >>"$1"', "sh", object_path, saved)
                status, body = bundle(target, operator, private_check)
                require(status == 500 and json.loads(body) == {"error": "bundle_unavailable"},
                        f"Operator did not receive a safe failure for {'corrupt' if corruption else 'missing'} evidence")
                require(bundle(target, reviewer, private_check)[0] == 404,
                        "An ungranted reviewer could distinguish damaged evidence from a missing check")
                require(bundle(target, other, private_check, "bundle-other")[0] == 404,
                        "A different workspace could distinguish damaged evidence from a missing check")
        finally:
            if not terminating:
                compose(target, "exec", "-T", "app", "mv", "-f", saved, object_path)
        require(bundle(target, operator, private_check)[0] == 200, "Restoring the original object did not restore bundle access")
        print("Scoped grants survived; missing/corrupt objects failed safely after authorization", flush=True)

        phase = "refusing startup with the wrong empty evidence volume"
        db_container = compose(target, "ps", "-q", "db").strip()
        compose(target, "stop", "app")
        wrong_volume_override.write_text(f"""services:
  app:
    restart: "no"
    volumes: !override
      - wrong-evidence-data:{EVIDENCE_DIRECTORY}
volumes:
  wrong-evidence-data:
""")
        execute(["docker", "compose", *options(target), "-f", str(wrong_volume_override),
                 "up", "-d", "--no-deps", "--no-build", "--pull", "never", "--force-recreate", "app"],
                environment=environment(target))
        wrong_volume = evidence_volume(target)
        require(wrong_volume != target_volume and wrong_volume == wrong_volume_name,
                "Wrong-volume fixture selected an unexpected volume")
        require(compose(target, "ps", "-q", "db").strip() == db_container and disk_records(target) == records,
                "Wrong-volume fixture changed the restored database")
        candidate = app_container(target)
        for _ in range(80):
            state = execute(["docker", "inspect", "--format", "{{.State.Status}}", candidate]).strip()
            if state == b"exited":
                break
            time.sleep(0.5)
        else:
            raise TestFailure("App did not exit when pointed at an empty evidence volume")
        require(b"The private evidence directory is missing required artifacts" in
                compose(target, "logs", "--no-color", "app"), "Startup did not report missing artifacts in the wrong volume")

        phase = "restarting the same database with its original evidence volume"
        compose(target, "up", "-d", "--no-deps", "--no-build", "--pull", "never", "--force-recreate", "app")
        wait_for_app(target)
        require(evidence_volume(target) == target_volume, "App did not return to the original evidence volume")
        require(bundle(target, operator, numbers[720])[0] == 200, "Original evidence volume did not restore bundle access")
        print("Startup refused the wrong empty volume and recovered with the original volume", flush=True)

        phase = "verifying separated evidence recovery with deploy/compose/external-postgres.yaml"
        pg_image = "postgres:16-alpine@sha256:e7642ac3e515e24afb33f63eb6a21f3326e4c0ae6110129f5ef206ee48502c93"
        ext_network = prefix + "-ext-net"
        ext_pg = prefix + "-ext-pg"
        ext_target = prefix + "-ext-target"
        ext_secret_pw = "ext-sep-pass-" + secrets.token_hex(8)
        ext_cleanup["networks"].append(ext_network)
        execute(["docker", "network", "create", ext_network])
        ext_cleanup["containers"].append(ext_pg)
        execute(["docker", "run", "-d", "--name", ext_pg, "--network", ext_network,
                 "-e", "POSTGRES_USER=extuser",
                 "-e", f"POSTGRES_PASSWORD={ext_secret_pw}",
                 "-e", "POSTGRES_DB=extsep",
                 pg_image])
        for _ in range(40):
            if run_subprocess(
                ["docker", "exec", ext_pg, "pg_isready", "-h", "127.0.0.1", "-U", "extuser", "-d", "extsep"]
            )[0] == 0:
                break
            time.sleep(0.5)
        else:
            raise TestFailure("Disposable external PostgreSQL container did not become ready")
        ext_url_file = scratch / "ext-sep-db-url"
        ext_url_file.write_text(f"postgres://extuser:{ext_secret_pw}@{ext_pg}:5432/extsep\n")
        # Readable by container UID 10001 (Dockerfile USER 10001:10001) inside the 0700 scratch dir.
        ext_url_file.chmod(0o644)
        ext_override = scratch / "ext-sep-override.yaml"
        ext_override.write_text(f"""services:
  app:
    image: {json.dumps(image_id)}
    build: !reset null
    networks:
      - frontend
      - ext_pg
networks:
  ext_pg:
    external: true
    name: {json.dumps(ext_network)}
""")
        ext_env = {**os.environ, "OPEN_COMPLIANCE_DATABASE_URL_FILE": str(ext_url_file)}
        ext_opts = ["--env-file", "/dev/null", "-p", ext_target, "-f", "compose.yaml",
                    "-f", "deploy/compose/external-postgres.yaml", "-f", "compose.evidence-store.yaml",
                    "-f", str(ext_override)]
        ext_cleanup["projects"].append((ext_target, ext_opts, ext_env))
        ext_restore_stdout, ext_restore_stderr = execute_output(
            ["scripts/workspace-recovery.sh", "restore", str(backup), *ext_opts],
            environment=ext_env,
        )
        ext_restore_out = ext_restore_stdout.decode(errors="replace")
        ext_restore_err = ext_restore_stderr.decode(errors="replace")
        ext_restore_combined = ext_restore_out + "\n" + ext_restore_err
        require(
            encryption_secret_value not in ext_restore_combined
            and ext_secret_pw not in ext_restore_combined,
            "External PG restore output leaked a secret value",
        )
        require(
            "Missing secret reference: env:OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE" in ext_restore_out
            and "Missing secret reference: compose_secret:app:encryption_secret" in ext_restore_out,
            "External PG restore did not report the expected missing secret references",
        )
        ext_verify_stdout, ext_verify_stderr = execute_output(
            ["docker", "compose", *ext_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "verify-recovery"], environment=ext_env)
        ext_verify_out = ext_verify_stdout.decode(errors="replace")
        ext_verify_err = ext_verify_stderr.decode(errors="replace")
        require(encryption_secret_value not in ext_verify_out and encryption_secret_value not in ext_verify_err,
                "External PG verify-recovery without secret leaked encryption secret")
        require("WARNING:" in ext_verify_err and "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE" in ext_verify_err,
                f"External PG verify-recovery without secret did not warn on stderr: {ext_verify_err}")
        ext_verify = json.loads(ext_verify_out)
        require(ext_verify == {**ready, "encryptionSecret": "secret_required"},
                f"External PG separated-evidence verify-recovery unexpected: {ext_verify}")

        # Verify wrong encryption secret warns (unverified) without leaking either secret.
        wrong_secret_value = base64.b64encode(secrets.token_bytes(32)).decode("ascii")
        wrong_secret_file = scratch / "wrong-encryption-secret"
        wrong_secret_file.write_text(wrong_secret_value + "\n")
        wrong_secret_file.chmod(0o644)
        ext_secret_opts = [*ext_opts, "-f", "compose.encryption-secret.yaml"]
        ext_wrong_env = {**ext_env, "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE": str(wrong_secret_file)}
        wrong_out_b, wrong_err_b = execute_output(
            ["docker", "compose", *ext_secret_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "verify-recovery"], environment=ext_wrong_env)
        wrong_out = wrong_out_b.decode(errors="replace")
        wrong_err = wrong_err_b.decode(errors="replace")
        for leaked in (encryption_secret_value, wrong_secret_value):
            require(leaked not in wrong_out and leaked not in wrong_err,
                    "External PG verify-recovery with wrong secret leaked secret material")
        require("WARNING:" in wrong_err and "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE" in wrong_err,
                f"External PG verify-recovery with wrong secret did not warn on stderr: {wrong_err}")
        require(json.loads(wrong_out) == {**ready, "encryptionSecret": "unverified"},
                f"External PG verify-recovery with wrong secret unexpected: {wrong_out}")

        # Verify matching encryption secret passes with encryptionSecret=verified and no warning.
        ext_good_env = {**ext_env, "OPEN_COMPLIANCE_ENCRYPTION_SECRET_FILE": str(encryption_secret_file)}
        good_out_b, good_err_b = execute_output(
            ["docker", "compose", *ext_secret_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "verify-recovery"], environment=ext_good_env)
        good_out = good_out_b.decode(errors="replace")
        good_err = good_err_b.decode(errors="replace")
        require(encryption_secret_value not in good_out and encryption_secret_value not in good_err,
                "External PG verify-recovery with matching secret leaked encryption secret")
        require("WARNING:" not in good_err,
                f"External PG verify-recovery with matching secret unexpectedly warned: {good_err}")
        require(json.loads(good_out) == ready,
                f"External PG verify-recovery with matching secret unexpected: {good_out}")
        ext_id = json.loads(execute(
            ["docker", "compose", *ext_opts, "run", "--rm", "--no-deps", "--pull", "never", "-T",
             "app", "instance-identity"], environment=ext_env).decode())
        require(ext_id["mode"] == "unconfirmed" and ext_id["collectionPaused"] is True,
                f"External PG separated-evidence restore did not start paused: {ext_id}")
        ext_backup = scratch / "ext-sep-backup"
        ext_backup_stdout, ext_backup_stderr = execute_output(
            ["scripts/workspace-recovery.sh", "backup", str(ext_backup), *ext_opts],
            environment=ext_env,
        )
        ext_backup_combined = (
            ext_backup_stdout.decode(errors="replace")
            + "\n"
            + ext_backup_stderr.decode(errors="replace")
        )
        require(
            ext_secret_pw not in ext_backup_combined
            and encryption_secret_value not in ext_backup_combined,
            "External PG separated-evidence backup output leaked a secret value",
        )
        ext_manifest_text = (ext_backup / "manifest").read_text()
        require(
            ext_secret_pw not in ext_manifest_text
            and encryption_secret_value not in ext_manifest_text,
            "External PG separated-evidence manifest leaked a secret value",
        )
        ext_manifest = json.loads(ext_manifest_text)
        require(ext_manifest["format"] == "open-compliance-postgres-v3"
                and ext_manifest["storageMode"] == "external"
                and ext_manifest["databaseDigest"] == sha256_file(ext_backup / "database.dump")
                and ext_manifest["evidenceDigest"] == sha256_file(ext_backup / "evidence.tar")
                and any(ref.get("name") == "open_compliance_database_url"
                        for ref in ext_manifest.get("secretReferences", [])),
                f"External PG separated-evidence manifest invalid: {ext_manifest}")
        print("External PostgreSQL separated-evidence restore, verification, pause check, and backup passed", flush=True)
    finally:
        cleanup_failed = False
        for _, ext_opts, ext_env in reversed(ext_cleanup["projects"]):
            subprocess.run(["docker", "compose", *ext_opts, "down", "--volumes", "--remove-orphans"],
                           env=ext_env, capture_output=True)
        for container in reversed(ext_cleanup["containers"]):
            subprocess.run(["docker", "rm", "-f", "-v", container], capture_output=True)
        for network in reversed(ext_cleanup["networks"]):
            subprocess.run(["docker", "network", "rm", network], capture_output=True)
        for project in reversed(owned):
            result = subprocess.run(["docker", "compose", *options(project), "down", "--volumes", "--remove-orphans"],
                                    env=environment(project), capture_output=True)
            if result.returncode:
                print(f"Could not clean up the owned fixture project {project}", file=sys.stderr)
                cleanup_failed = True
        if target in owned and wrong_volume_override.exists():
            volume = subprocess.run(["docker", "volume", "inspect", "--format",
                                     '{{index .Labels "com.docker.compose.project"}}', wrong_volume_name],
                                    capture_output=True)
            if volume.returncode == 0:
                if volume.stdout.decode().strip() != target:
                    print("Refusing to remove an unowned alternate evidence volume", file=sys.stderr)
                    cleanup_failed = True
                elif subprocess.run(["docker", "volume", "rm", wrong_volume_name], capture_output=True).returncode:
                    print("Could not clean up the owned alternate evidence volume", file=sys.stderr)
                    cleanup_failed = True
        if terminating:
            time.sleep(2)
            for _, ext_opts, ext_env in reversed(ext_cleanup["projects"]):
                subprocess.run(["docker", "compose", *ext_opts, "down", "--volumes", "--remove-orphans"],
                               env=ext_env, capture_output=True)
            for project in reversed(owned):
                subprocess.run(["docker", "compose", *options(project), "down", "--volumes", "--remove-orphans"],
                               env=environment(project), capture_output=True)
            sweep_projects = [proj for proj, _, _ in reversed(ext_cleanup["projects"])] + list(reversed(owned))
            for proj in sweep_projects:
                cids = subprocess.run(
                    ["docker", "ps", "-aq", "--filter", f"label=com.docker.compose.project={proj}"],
                    capture_output=True,
                ).stdout.decode(errors="replace").split()
                for cid in cids:
                    subprocess.run(["docker", "rm", "-f", "-v", cid], capture_output=True)
            for container in reversed(ext_cleanup["containers"]):
                subprocess.run(["docker", "rm", "-f", "-v", container], capture_output=True)
            for proj in sweep_projects:
                vols = subprocess.run(
                    ["docker", "volume", "ls", "-q", "--filter", f"label=com.docker.compose.project={proj}"],
                    capture_output=True,
                ).stdout.decode(errors="replace").split()
                for vol in vols:
                    subprocess.run(["docker", "volume", "rm", "-f", vol], capture_output=True)
                nets = subprocess.run(
                    ["docker", "network", "ls", "-q", "--filter", f"label=com.docker.compose.project={proj}"],
                    capture_output=True,
                ).stdout.decode(errors="replace").split()
                for net in nets:
                    subprocess.run(["docker", "network", "rm", net], capture_output=True)
            for network in reversed(ext_cleanup["networks"]):
                subprocess.run(["docker", "network", "rm", network], capture_output=True)
        if cleanup_failed and sys.exc_info()[0] is None:
            raise TestFailure("Owned project cleanup failed")


terminating = False


def handle_termination_signal(signum, _frame):
    global terminating
    if terminating:
        return
    terminating = True
    raise SystemExit(128 + signum)


for _sig in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
    signal.signal(_sig, handle_termination_signal)

phase = "setting up separate-evidence fixture"
try:
    with tempfile.TemporaryDirectory(prefix="open-compliance-evidence-recovery-test.", dir="/tmp") as directory:
        run(Path(directory))
except TestFailure as error:
    print(f"Separate-evidence recovery failed during {phase}. {error}", file=sys.stderr)
    raise SystemExit(1)
PY
