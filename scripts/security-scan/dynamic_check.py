#!/usr/bin/env python3
"""Area 5 Suite A: OpenAPI, Auth, Session, RBAC, Isolation, Upload, Headers, CSRF, and CORS verifier."""

import hashlib
import http.client
import json
import os
import re
import subprocess
import urllib.parse

REACH_ORDER = {"assigned_work": 1, "own_controls": 2, "workspace": 3}
PRESET_GRANTS = {
    "administrator": {
        "workspace_administration": "workspace",
        "test_settings": "workspace",
        "legal_hold": "workspace",
    },
    "compliance_manager": {
        "program_management": "workspace",
        "contribution": "workspace",
        "approval": "workspace",
        "test_settings": "workspace",
        "privacy": "workspace",
    },
    "control_owner": {"contribution": "own_controls"},
    "contributor": {"contribution": "assigned_work"},
    "approver": {"approval": "workspace"},
}

OAUTH_PRESENTING_ROUTES = {
    "/api/connectors/slack/complete",
    "/api/connectors/google-workspace/complete",
}

# Deployment modes the approval example does not run in: these routes answer everyone with 404.
SWITCHED_OFF_PREFIXES = ("/api/platform/v1/", "/api/workspace-exports")

# Longest life of the session cookie: SESSION_MAX_AGE_SECONDS in apps/api/crates/core/src/access.
SESSION_MAX_AGE_SECONDS = 30 * 24 * 60 * 60

MINIMAL_PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
MINIMAL_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
    b"\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
)


def parse_target_url(target_url):
    parsed_target = urllib.parse.urlparse(target_url)
    if parsed_target.scheme != "http":
        raise SystemExit(
            f"Refusing to run Area 5 against unsupported scheme '{parsed_target.scheme or '<missing>'}' "
            f"(Area 5 supports loopback http:// targets only): {target_url}"
        )
    if parsed_target.hostname not in ("127.0.0.1", "localhost", "::1"):
        raise SystemExit(f"Refusing to run Area 5 against non-loopback host: {parsed_target.hostname}")
    host = parsed_target.hostname
    port = parsed_target.port or 80
    return host, port


def headers_multi(header_list):
    out = {}
    for k, v in header_list:
        out.setdefault(k.lower(), []).append(v)
    return out


def extract_cookie(header_list):
    for k, v in header_list:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0].strip()
            if first.startswith(("oc_loopback_session=", "__Host-oc_session=")):
                name, val = first.split("=", 1)
                return name, val, v
    return None, None, None


def session_cookie_ok(header):
    """The session cookie carries every protective flag and ends within the longest session."""
    flags = [part.strip() for part in (header or "").split(";")]
    ages = [int(flag[8:]) for flag in flags if re.fullmatch(r"Max-Age=\d+", flag)]
    return (
        all(flag in flags for flag in ("HttpOnly", "SameSite=Strict", "Path=/"))
        and len(ages) == 1
        and 0 < ages[0] <= SESSION_MAX_AGE_SECONDS
    )


def role_admitted(cap_label, role, presets):
    if cap_label == "public":
        return True
    if not cap_label or cap_label.startswith("api_token:"):
        return False
    held = {}
    if role == "operator":
        for p in presets:
            for cap, reach in PRESET_GRANTS.get(p, {}).items():
                if cap not in held or REACH_ORDER[reach] > REACH_ORDER[held[cap]]:
                    held[cap] = reach

    def eval_term(term):
        term = term.strip()
        if term == "any_internal_member":
            return role == "operator"
        if term == "administrator_preset":
            return role == "operator" and "administrator" in presets
        if term in ("reviewer", "tester", "participant"):
            return role == term
        if ":" in term and role == "operator":
            cap, req = term.split(":", 1)
            actual = held.get(cap)
            return actual is not None and REACH_ORDER[actual] >= REACH_ORDER[req]
        return False

    if " & " in cap_label:
        return all(eval_term(t) for t in cap_label.split(" & "))
    return any(eval_term(t) for t in cap_label.split(" | "))


def fill_path(path):
    def repl(match):
        name = match.group(1).lower()
        if name in ("version", "revision"):
            return "1"
        if any(tok in name for tok in ("slug", "code", "key", "provider")):
            return "nonexistent"
        return "00000000-0000-0000-0000-000000000000"

    return re.sub(r"\{([^}]+)\}", repl, path)


def psql_env_from_database_url(base_env, url):
    env = dict(base_env)
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname:
        env["PGHOST"] = parsed.hostname
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username is not None:
        env["PGUSER"] = urllib.parse.unquote(parsed.username)
    if parsed.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parsed.password)
        env.pop("PGPASSFILE", None)
    db_name = urllib.parse.unquote(parsed.path.lstrip("/"))
    if db_name:
        env["PGDATABASE"] = db_name
    qs = urllib.parse.parse_qs(parsed.query)
    if "sslmode" in qs and qs["sslmode"]:
        env["PGSSLMODE"] = qs["sslmode"][0]
    return env


def inspect_dl_headers(header_list):
    hm = headers_multi(header_list)
    cd = (hm.get("content-disposition") or [""])[0]
    xcto = (hm.get("x-content-type-options") or [""])[0]
    csp = (hm.get("content-security-policy") or [""])[0]
    cc = (hm.get("cache-control") or [""])[0]
    return {
        "has_attachment": "attachment" in cd.lower(),
        "has_nosniff": xcto.lower() == "nosniff",
        "has_sandbox_csp": "sandbox" in csp.lower() and "default-src 'none'" in csp.lower(),
        "has_no_store": "no-store" in cc.lower(),
    }


class DynamicClient:
    def __init__(self, target_url, origin):
        self.target_url = target_url.rstrip("/")
        self.origin = origin.rstrip("/")
        self.host, self.port = parse_target_url(self.target_url)
        self.unanswered = 0

    def raw_request(self, method, path, headers=None, body=None, timeout=15):
        conn = http.client.HTTPConnection(self.host, self.port, timeout=timeout)
        try:
            conn.putrequest(method.upper(), path, skip_accept_encoding=False)
            items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
            has_cl = any(k.lower() == "content-length" for k, _ in items)
            for k, v in items:
                conn.putheader(k, v)
            if body is not None:
                if isinstance(body, str):
                    body = body.encode("utf-8")
                if not has_cl:
                    conn.putheader("Content-Length", str(len(body)))
                conn.endheaders(body)
            else:
                if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and not has_cl:
                    conn.putheader("Content-Length", "0")
                conn.endheaders()
            resp = conn.getresponse()
            return resp.status, resp.getheaders(), resp.read()
        except (OSError, http.client.HTTPException):
            # A panic, or the app is gone. No check expects 0, and dynamic_gate.py reads the count.
            self.unanswered += 1
            return 0, [], b""
        finally:
            conn.close()

    def sign_in_example(self, member_id, cookie=None):
        body = json.dumps({"memberId": member_id}).encode("utf-8")
        headers = {"Content-Type": "application/json", "Origin": self.origin}
        if cookie:
            headers["Cookie"] = cookie
        st, rh, rb = self.raw_request(
            "POST",
            "/api/example/session",
            headers=headers,
            body=body,
        )
        cname, cval, raw_hdr = extract_cookie(rh)
        return st, cname, cval, raw_hdr, rb

    def verify_role_switch_revokes_old_token(self, cookie_name, old_tok, target_member="example-reviewer"):
        st_sw, _, new_tok, _, _ = self.sign_in_example(
            target_member,
            cookie=f"{cookie_name}={old_tok}",
        )
        st_old_after_switch, _, _ = self.raw_request(
            "GET",
            "/api/session",
            headers={"Cookie": f"{cookie_name}={old_tok}"},
        )
        return st_sw, new_tok, st_old_after_switch, (st_sw == 204 and st_old_after_switch == 401)


def run_suite(target_url, origin, openapi_path, out_file, server_bin="", include_rate_limit=False):
    client = DynamicClient(target_url, origin)

    with open(openapi_path, "r", encoding="utf-8") as fh:
        spec = json.load(fh)

    operations = []
    for path, methods in spec.get("paths", {}).items():
        for method, meta in methods.items():
            if method.lower() not in ("get", "post", "put", "patch", "delete"):
                continue
            operations.append((method.upper(), path, meta.get("x-required-capability", "")))

    non_public_ops = [op for op in operations if op[2] != "public"]

    results = {
        "target": client.target_url,
        "origin": client.origin,
        "openapi_operations_total": len(operations),
        "openapi_non_public_operations": len(non_public_ops),
    }

    # 5.1 Auth & Session Lifecycle
    st_op, cookie_name, op_tok, op_cookie_hdr, _ = client.sign_in_example("example-operator")
    if st_op != 204 or not op_tok:
        raise SystemExit(f"Failed to sign in as example-operator: HTTP {st_op}")

    unauth_failures = []
    unauth_checked = 0
    for method, path, cap in non_public_ops:
        req_path = fill_path(path)
        hdrs = {"Origin": client.origin} if method in ("POST", "PUT", "PATCH", "DELETE") else {}
        for mode, cookie_hdr in (
            ("none", None),
            ("malformed", f"{cookie_name}=not-hex"),
            ("unknown64", f"{cookie_name}={'0' * 64}"),
        ):
            h = dict(hdrs)
            if cookie_hdr:
                h["Cookie"] = cookie_hdr
            st, _, _ = client.raw_request(method, req_path, headers=h)
            unauth_checked += 1
            ok = (
                st == 404
                if path.startswith(SWITCHED_OFF_PREFIXES)
                else st == 401 or (st == 303 and path in OAUTH_PRESENTING_ROUTES)
            )
            if not ok:
                unauth_failures.append({"mode": mode, "method": method, "path": path, "status": st})

    dup_cookie_failures = []
    for path in ("/api/check-summaries", "/api/members", "/api/documents", "/api/session"):
        st, _, _ = client.raw_request(
            "GET",
            path,
            headers=[("Cookie", f"{cookie_name}={op_tok}"), ("Cookie", f"{cookie_name}={'a' * 64}")],
        )
        if st != 401:
            dup_cookie_failures.append({"path": path, "status": st})

    token_route_failures = []
    for method, path, cap in non_public_ops:
        if cap.startswith("api_token:"):
            hdrs = {"Cookie": f"{cookie_name}={op_tok}"}
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                hdrs["Origin"] = client.origin
            st, _, _ = client.raw_request(method, fill_path(path), headers=hdrs)
            if st != 401:
                token_route_failures.append({"method": method, "path": path, "status": st})

    _, rev_tok, _, role_switch_ok = client.verify_role_switch_revokes_old_token(cookie_name, op_tok, "example-reviewer")
    st_signout, _, _ = client.raw_request(
        "DELETE",
        "/api/session",
        headers={"Cookie": f"{cookie_name}={rev_tok}", "Origin": client.origin},
    )
    st_after_signout, _, _ = client.raw_request("GET", "/api/session", headers={"Cookie": f"{cookie_name}={rev_tok}"})
    st_metrics_unauth, _, _ = client.raw_request("GET", "/api/metrics")

    results["5.1_auth_and_session"] = {
        "unauth_probes": unauth_checked,
        "unauth_failures": unauth_failures,
        "duplicate_cookie_failures": dup_cookie_failures,
        "token_route_session_failures": token_route_failures,
        "cookie_flags_ok": session_cookie_ok(op_cookie_hdr),
        "role_switch_revokes_old_token": role_switch_ok,
        "signout_revokes_token": st_signout in (200, 204) and st_after_signout == 401,
        "metrics_disabled_404": st_metrics_unauth == 404,
    }

    # 5.2 RBAC across all 4 example roles + narrow presets
    def probe_role_matrix(tok, role, presets):
        disallowed_checked = 0
        disallowed_failures = []
        allowed_get_200 = 0
        for method, path, cap in non_public_ops:
            admitted = role_admitted(cap, role, presets)
            if not admitted:
                hdrs = {"Cookie": f"{cookie_name}={tok}"}
                if method in ("POST", "PUT", "PATCH", "DELETE"):
                    hdrs["Origin"] = client.origin
                st_p, _, _ = client.raw_request(method, fill_path(path), headers=hdrs)
                disallowed_checked += 1
                expected = {401} if cap.startswith("api_token:") else {403}
                if path in OAUTH_PRESENTING_ROUTES:
                    expected.add(303)
                if path.startswith(SWITCHED_OFF_PREFIXES):
                    expected = {404}
                if st_p not in expected:
                    disallowed_failures.append({"method": method, "path": path, "cap": cap, "status": st_p})
            elif method == "GET" and "{" not in path:
                st_g, _, _ = client.raw_request("GET", path, headers={"Cookie": f"{cookie_name}={tok}"})
                if st_g == 200:
                    allowed_get_200 += 1
        return {
            "disallowed_checked": disallowed_checked,
            "disallowed_failures": disallowed_failures,
            "allowed_parameterless_get_200": allowed_get_200,
        }

    rbac_summary = {"example_roles": {}, "narrow_presets": {}, "one_time_code_replay": []}
    role_tokens = {}
    for member_id, role, presets in (
        ("example-operator", "operator", ["administrator", "compliance_manager"]),
        ("example-reviewer", "reviewer", []),
        ("example-tester", "tester", []),
        ("example-participant", "participant", []),
    ):
        st, _, tok, _, _ = client.sign_in_example(member_id)
        role_tokens[member_id] = tok
        res = probe_role_matrix(tok, role, presets)
        res["signin_status"] = st
        rbac_summary["example_roles"][member_id] = res

    # Re-authenticate as example-operator and provision 3 narrow-preset operators
    _, _, op_tok, _, _ = client.sign_in_example("example-operator")
    role_tokens["example-operator"] = op_tok
    for preset_name in ("contributor", "approver", "control_owner"):
        new_id = f"sec-scan-{preset_name}"
        st_m, _, rb_m = client.raw_request(
            "POST",
            "/api/members",
            headers={
                "Cookie": f"{cookie_name}={op_tok}",
                "Origin": client.origin,
                "Content-Type": "application/json",
            },
            body=json.dumps({
                "workspaceId": "approval-example",
                "memberId": "example-operator",
                "newMemberId": new_id,
                "displayName": f"Scan {preset_name}",
                "role": "operator",
                "presets": [preset_name],
                "requestId": f"req-{new_id}",
            }).encode("utf-8"),
        )
        jb_m = json.loads(rb_m) if st_m in (200, 201) else {}
        ac = jb_m.get("accessCode")
        code = ac.get("code") if isinstance(ac, dict) else (ac or jb_m.get("code"))
        if st_m in (200, 201) and code:
            st_in, rh_in, _ = client.raw_request(
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json", "Origin": client.origin},
                body=json.dumps({"code": code}).encode("utf-8"),
            )
            _, p_tok, _ = extract_cookie(rh_in)
            st_rep, _, _ = client.raw_request(
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json", "Origin": client.origin},
                body=json.dumps({"code": code}).encode("utf-8"),
            )
            rbac_summary["one_time_code_replay"].append(
                {"member_id": new_id, "first_status": st_in, "replay_status": st_rep, "ok": st_in == 204 and st_rep == 401}
            )
            if st_in == 204 and p_tok:
                rbac_summary["narrow_presets"][preset_name] = probe_role_matrix(p_tok, "operator", [preset_name])
                client.raw_request("DELETE", "/api/session", headers={"Cookie": f"{cookie_name}={p_tok}", "Origin": client.origin})
        else:
            rbac_summary["narrow_presets"][preset_name] = {"create_status": st_m, "skipped": True}

    results["5.2_rbac_and_presets"] = rbac_summary

    # Re-authenticate as example-operator for 5.3 - 5.7
    _, _, op_tok, _, _ = client.sign_in_example("example-operator")
    role_tokens["example-operator"] = op_tok

    # 5.3 Optional cross-workspace isolation check (only if DATABASE_URL env var + --api-bin present)
    db_url = os.environ.get("DATABASE_URL", "")
    if db_url and server_bin and os.path.isfile(server_bin):
        ws2_id = "sec-scan-ws2"
        iso = {"executed": True, "cross_workspace_failures": []}
        try:
            psql_env = psql_env_from_database_url(os.environ, db_url)
            subprocess.run(
                ["psql", "-v", "ON_ERROR_STOP=1", "-c", f"INSERT INTO workspaces (id) VALUES ('{ws2_id}') ON CONFLICT DO NOTHING;"],
                env=psql_env,
                check=True,
                stdout=subprocess.DEVNULL,
                stderr=subprocess.PIPE,
            )
            proc = subprocess.run(
                [server_bin, "issue-access", ws2_id, "ws2-operator", "operator"],
                env=os.environ.copy(),
                check=True,
                capture_output=True,
                text=True,
            )
            m = re.search(r"\b([0-9a-f]{64})\b", proc.stdout + "\n" + proc.stderr)
            if not m:
                iso["error"] = "could not parse one-time access code from issue-access output"
            else:
                st_ws2, rh_ws2, _ = client.raw_request(
                    "POST",
                    "/api/session",
                    headers={"Content-Type": "application/json", "Origin": client.origin},
                    body=json.dumps({"code": m.group(1)}).encode("utf-8"),
                )
                _, ws2_tok, _ = extract_cookie(rh_ws2)
                if st_ws2 != 204 or not ws2_tok:
                    iso["error"] = f"ws2 sign-in failed: HTTP {st_ws2}"
                else:
                    st_c, _, rb_c = client.raw_request(
                        "POST",
                        "/api/vendors",
                        headers={
                            "Cookie": f"{cookie_name}={ws2_tok}",
                            "Origin": client.origin,
                            "Content-Type": "application/json",
                        },
                        body=json.dumps({
                            "workspaceId": ws2_id,
                            "memberId": "ws2-operator",
                            "requestId": "sec-scan-ws2-vendor-1",
                            "name": "WS2 Isolated Vendor",
                            "service": "Log archival",
                            "ownerMemberId": "ws2-operator",
                            "dataShared": "internal",
                            "processingRole": "none",
                            "country": "Germany",
                        }).encode("utf-8"),
                    )
                    jb_c = json.loads(rb_c) if st_c in (200, 201) else {}
                    ws2_vendor_id = (jb_c.get("vendor") or {}).get("id") or jb_c.get("id")
                    if ws2_vendor_id:
                        st_real, _, rb_real = client.raw_request(
                            "GET",
                            f"/api/vendors/{ws2_vendor_id}",
                            headers={"Cookie": f"{cookie_name}={op_tok}"},
                        )
                        st_miss, _, rb_miss = client.raw_request(
                            "GET",
                            "/api/vendors/00000000-0000-0000-0000-000000000000",
                            headers={"Cookie": f"{cookie_name}={op_tok}"},
                        )
                        iso["ws1_to_ws2_vendor_status"] = st_real
                        iso["byte_identical_404"] = st_real == 404 and st_miss == 404 and rb_real == rb_miss
                        if not iso["byte_identical_404"]:
                            iso["cross_workspace_failures"].append(
                                {"probe": "ws1_to_ws2_vendor", "status": st_real, "miss_status": st_miss}
                            )
        except Exception as exc:
            iso["error"] = str(exc)
        results["5.3_cross_workspace_isolation"] = iso
    else:
        results["5.3_cross_workspace_isolation"] = {
            "executed": False,
            "reason": "DATABASE_URL env var and/or --api-bin not supplied",
        }

    # 5.4 Upload hardening & download/export header checks
    def upload_doc(req_id, file_name, payload, content_type="application/octet-stream", digest=None):
        sha = digest if digest is not None else ("sha256:" + hashlib.sha256(payload).hexdigest())
        qs = urllib.parse.urlencode({
            "workspaceId": "approval-example",
            "memberId": "example-operator",
            "requestId": req_id,
            "title": f"Security Scan {req_id}",
            "classification": "internal",
            "ownerMemberId": "example-operator",
            "fileName": file_name,
            "sha256": sha,
        })
        return client.raw_request(
            "POST",
            f"/api/documents?{qs}",
            headers={
                "Cookie": f"{cookie_name}={op_tok}",
                "Origin": client.origin,
                "Content-Type": content_type,
            },
            body=payload,
        )

    upload_cases = {}
    st_pdf, _, rb_pdf = upload_doc("scan-pdf-1", "scan-valid.pdf", MINIMAL_PDF, "application/pdf")
    upload_cases["valid_pdf"] = st_pdf
    jb_pdf = json.loads(rb_pdf) if st_pdf in (200, 201) else {}
    uploaded_doc_id = (jb_pdf.get("document") or {}).get("id") or jb_pdf.get("id")
    for label, fname, body, ct in (
        ("valid_png", "scan-valid.png", MINIMAL_PNG, "image/png"),
        ("valid_txt", "scan-valid.txt", b"Plain security scan text.\n", "text/plain"),
        ("valid_csv", "scan-valid.csv", b"col1,col2\nval1,val2\n", "text/csv"),
        ("neg_html_as_txt", "poly.txt", b"<!DOCTYPE html><html><script>alert(1)</script></html>", "text/plain"),
        ("neg_svg_as_txt", "poly.txt", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", "text/plain"),
        ("neg_double_ext", "report.pdf.exe", MINIMAL_PDF, "application/pdf"),
        ("neg_pdf_magic_mismatch", "fake.pdf", b"not a pdf", "application/pdf"),
        ("neg_bidi_name", "scan-\u202efdp.pdf", MINIMAL_PDF, "application/pdf"),
        ("neg_forward_slash_traversal", "../outside.pdf", MINIMAL_PDF, "application/pdf"),
        ("neg_backslash_traversal", "..\\outside.pdf", MINIMAL_PDF, "application/pdf"),
    ):
        st_u, _, _ = upload_doc(f"scan-{label}", fname, body, ct)
        upload_cases[label] = st_u

    download_header_checks = {}

    def check_dl(name, method, path, body_obj=None):
        hdrs = {"Cookie": f"{cookie_name}={op_tok}"}
        payload = None
        if method != "GET":
            hdrs["Origin"] = client.origin
        if body_obj is not None:
            hdrs["Content-Type"] = "application/json"
            payload = json.dumps(body_obj).encode("utf-8")
        st_d, rh_d, _ = client.raw_request(method, path, headers=hdrs, body=payload)
        st_u, _, _ = client.raw_request(method, path, headers={"Origin": client.origin} if method != "GET" else {}, body=payload)
        download_header_checks[name] = {
            "status": st_d,
            "unauth_status": st_u,
            "headers": inspect_dl_headers(rh_d),
        }

    if uploaded_doc_id:
        check_dl("document_version_download", "GET", f"/api/documents/{uploaded_doc_id}/versions/1/download")
    check_dl("processing_activities_direct_export", "GET", "/api/processing-activities/export?role=controller&format=json")
    check_dl("workspace_activity_export", "GET", "/api/workspace/activity/export?format=csv&from=2026-01-01&to=2027-01-01")
    check_dl("policy_revision_export", "GET", "/api/program/policies/1/revisions/1/export")
    check_dl("dsr_export", "POST", "/api/data-subject-requests/export", {
        "workspaceId": "approval-example",
        "memberId": "example-operator",
        "periodFrom": "2026-01-01",
        "periodUntil": "2027-01-01",
    })

    for list_name, list_path, key_name, export_tmpl, method in (
        ("processing_activity_export_download", "/api/processing-activities/exports", "exports", "/api/processing-activities/exports/{id}/download", "GET"),
        ("applicability_statement_export", "/api/program/applicability-statements", "statements", "/api/program/applicability-statements/{id}/export", "POST"),
        ("iso27001_soa_export", "/api/iso-27001/soa-versions", "versions", "/api/iso-27001/soa-versions/{id}/export", "POST"),
        ("risk_snapshot_export", "/api/program/risks/snapshots", "snapshots", "/api/program/risks/snapshots/{id}/export", "POST"),
    ):
        st_l, _, rb_l = client.raw_request("GET", list_path, headers={"Cookie": f"{cookie_name}={op_tok}"})
        if st_l == 200:
            items = (json.loads(rb_l) or {}).get(key_name) or []
            if items and items[0].get("id"):
                body_obj = {"workspaceId": "approval-example", "memberId": "example-operator"} if method == "POST" else None
                check_dl(list_name, method, export_tmpl.format(id=items[0]["id"]), body_obj)

    results["5.4_uploads_and_downloads"] = {
        "upload_cases": upload_cases,
        "download_header_checks": download_header_checks,
    }

    # 5.5 Security headers audit
    audit_headers = [
        "content-security-policy",
        "x-content-type-options",
        "x-frame-options",
        "referrer-policy",
        "strict-transport-security",
        "permissions-policy",
        "cache-control",
        "cross-origin-opener-policy",
        "cross-origin-resource-policy",
        "server",
        "x-powered-by",
    ]
    header_audit = {}
    for label, path, use_auth in (
        ("root_html", "/", False),
        ("api_health", "/api/health", False),
        ("api_session_auth", "/api/session", True),
        ("api_check_summaries_auth", "/api/check-summaries", True),
    ):
        hdrs = {"Cookie": f"{cookie_name}={op_tok}"} if use_auth else {}
        st, rh, _ = client.raw_request("GET", path, headers=hdrs)
        hm = headers_multi(rh)
        header_audit[label] = {
            "status": st,
            "present": {k: hm[k] for k in audit_headers if k in hm},
            "missing": [k for k in audit_headers[:9] if k not in hm],
        }
    results["5.5_security_headers"] = header_audit

    # 5.6 CSRF / Origin protection
    csrf_failures = []
    csrf_checked = 0
    csrf_targets = (
        ("POST", "/api/example/session", False, b'{"memberId":"example-operator"}'),
        ("POST", "/api/session", False, b'{"code":"0000000000000000000000000000000000000000000000000000000000000000"}'),
        ("POST", "/api/members", True, b"{}"),
        ("PUT", "/api/trust-center/settings", True, b"{}"),
    )
    for method, path, need_auth, payload in csrf_targets:
        base = [("Cookie", f"{cookie_name}={op_tok}")] if need_auth else []
        for case, extra in (
            ("no_origin", [("Content-Type", "application/json")]),
            ("evil_origin", [("Origin", "https://evil.example"), ("Content-Type", "application/json")]),
            ("null_origin", [("Origin", "null"), ("Content-Type", "application/json")]),
            ("duplicate_origin", [("Origin", client.origin), ("Origin", "https://evil.example"), ("Content-Type", "application/json")]),
            ("simple_text_plain", [("Origin", "https://evil.example"), ("Content-Type", "text/plain")]),
            ("simple_form", [("Origin", "https://evil.example"), ("Content-Type", "application/x-www-form-urlencoded")]),
        ):
            st, _, _ = client.raw_request(method, path, headers=base + extra, body=payload)
            csrf_checked += 1
            if st != 403:
                csrf_failures.append({"case": case, "method": method, "path": path, "status": st})

    results["5.6_csrf_origin_protection"] = {
        "probes": csrf_checked,
        "failures": csrf_failures,
    }

    # 5.7 CORS policy
    cors_failures = []
    cors_answered = 0
    for path in ("/api/check-summaries", "/api/session", "/api/health"):
        for bad_origin in ("https://evil.example", "null", f"{client.origin}.evil.example"):
            for method in ("OPTIONS", "GET", "POST"):
                st, rh, _ = client.raw_request(
                    method,
                    path,
                    headers={"Origin": bad_origin, "Cookie": f"{cookie_name}={op_tok}"},
                )
                hm = headers_multi(rh)
                cors_answered += st != 0
                if "access-control-allow-origin" in hm or "access-control-allow-credentials" in hm:
                    cors_failures.append({"method": method, "path": path, "origin": bad_origin, "status": st})

    results["5.7_cors_policy"] = {
        "probes": cors_answered,
        "failures": cors_failures,
    }

    if include_rate_limit:
        throttled_at = None
        retry_after = None
        for idx in range(1, 20):
            st_rl, rh_rl, _ = client.raw_request(
                "POST",
                "/api/session",
                headers={"Origin": client.origin, "Content-Type": "application/json"},
                body=json.dumps({"code": f"{idx:064x}"}).encode("utf-8"),
            )
            if st_rl == 429:
                throttled_at = idx
                retry_after = headers_multi(rh_rl).get("retry-after", [None])[0]
                break
        results["5.1_signin_rate_limiting"] = {
            "throttled_at_attempt": throttled_at,
            "retry_after": retry_after,
        }

    results["unanswered"] = client.unanswered
    with open(out_file, "w", encoding="utf-8") as fh:
        json.dump(results, fh, indent=2)
    # No counts of failures: the job log is public, and the report has them.
    print("Area 5 Suite A done")
    return results


def main():
    run_suite(
        target_url=os.environ["OC_SCAN_TARGET_URL"],
        origin=os.environ["OC_SCAN_ORIGIN"],
        openapi_path=os.environ["OC_SCAN_OPENAPI"],
        out_file=os.environ["OC_SCAN_OUT_FILE"],
        server_bin=os.environ.get("OC_SCAN_SERVER_BIN", ""),
        include_rate_limit=os.environ.get("OC_SCAN_INCLUDE_RATE_LIMIT", "0") == "1",
    )


if __name__ == "__main__":
    main()
