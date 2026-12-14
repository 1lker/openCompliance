#!/usr/bin/env python3
"""Turn Area 5 results into a pass/fail verdict and a Markdown summary.

Reads dynamic_check.py's JSON report and, when given, zap_scan.py's zap-summary.json. Prints a
Markdown summary (for $GITHUB_STEP_SUMMARY) and exits 1 when any security property regressed:

- an unauthenticated, cross-role or token-only request was let through,
- session cookies lost a flag, or role switch / sign-out stopped revoking the old session,
- a one-time access code could be replayed,
- an upload that must be refused was stored, or a download lost its hardening headers,
- a cross-origin write was accepted (CSRF) or a foreign origin got CORS headers,
- ZAP raised a High-risk alert, or a signed-in ZAP pass lost its session.

Missing HSTS and similar headers are reported but do not fail: the scan target is plain-HTTP
loopback, where the app correctly leaves them out.

Usage: dynamic_gate.py DYNAMIC_JSON [ZAP_SUMMARY_JSON]
Stdlib only.
"""

import json
import sys


def main(argv):
    if len(argv) not in (2, 3):
        raise SystemExit(__doc__)
    with open(argv[1], encoding="utf-8") as fh:
        dyn = json.load(fh)
    zap = None
    if len(argv) == 3:
        with open(argv[2], encoding="utf-8") as fh:
            zap = json.load(fh)

    problems = []
    rows = []

    def check(label, ok, detail=""):
        rows.append((label, ok, detail))
        if not ok:
            problems.append(f"{label}: {detail}" if detail else label)

    auth = dyn.get("5.1_auth_and_session", {})
    check(
        "Unauthenticated requests refused",
        not auth.get("unauth_failures"),
        f"{len(auth.get('unauth_failures') or [])} of {auth.get('unauth_probes', 0)} probes let through",
    )
    check("Duplicate session cookies refused", not auth.get("duplicate_cookie_failures"),
          f"{len(auth.get('duplicate_cookie_failures') or [])} failures")
    check("Token-only routes refuse browser sessions", not auth.get("token_route_session_failures"),
          f"{len(auth.get('token_route_session_failures') or [])} failures")
    for key, label in (
        ("cookie_flags_ok", "Session cookie flags (HttpOnly, SameSite=Strict, Path, Max-Age)"),
        ("role_switch_revokes_old_token", "Role switch revokes the old session"),
        ("signout_revokes_token", "Sign-out revokes the session"),
        ("metrics_disabled_404", "Metrics endpoint off by default"),
    ):
        check(label, auth.get(key) is True, "expected true")

    rbac = dyn.get("5.2_rbac_and_presets", {})
    role_results = dict(rbac.get("example_roles", {}))
    role_results.update({f"preset {k}": v for k, v in rbac.get("narrow_presets", {}).items()})
    for name, res in sorted(role_results.items()):
        if res.get("skipped"):
            check(f"Role matrix: {name}", False, f"could not create the member (HTTP {res.get('create_status')})")
            continue
        failures = res.get("disallowed_failures") or []
        check(
            f"Role matrix: {name}",
            not failures and res.get("disallowed_checked", 0) > 0,
            f"{len(failures)} of {res.get('disallowed_checked', 0)} forbidden calls allowed",
        )
    replays = rbac.get("one_time_code_replay") or []
    check("One-time access codes cannot be replayed", bool(replays) and all(r.get("ok") for r in replays),
          f"{sum(1 for r in replays if not r.get('ok'))} replayable")

    up = dyn.get("5.4_uploads_and_downloads", {})
    bad_uploads = [
        k for k, v in (up.get("upload_cases") or {}).items()
        if (k.startswith("neg_") and not 400 <= int(v) < 500) or (k.startswith("valid_") and int(v) != 201)
    ]
    check("Upload type and name checks", not bad_uploads, ", ".join(bad_uploads))
    bad_downloads = [
        k for k, v in (up.get("download_header_checks") or {}).items()
        if v.get("unauth_status") != 401 or not all((v.get("headers") or {}).values())
    ]
    check("Download auth and hardening headers", not bad_downloads, ", ".join(bad_downloads))

    csrf = dyn.get("5.6_csrf_origin_protection", {})
    check("Cross-origin writes refused (CSRF)", not csrf.get("failures") and csrf.get("probes", 0) > 0,
          f"{len(csrf.get('failures') or [])} of {csrf.get('probes', 0)} accepted")
    cors = dyn.get("5.7_cors_policy", {})
    check("No CORS headers for foreign origins", not cors.get("failures") and cors.get("probes", 0) > 0,
          f"{len(cors.get('failures') or [])} of {cors.get('probes', 0)} leaked")

    if zap is not None:
        for label, p in sorted((zap.get("passes") or {}).items()):
            high = int((p.get("risk_counts") or {}).get("High", 0))
            check(f"ZAP {label}: no High alerts", high == 0, f"{high} High")
            if label != "unauth":
                alive = p.get("session_alive_before") and p.get("session_alive_after") and p.get("authenticated_200_ok")
                check(f"ZAP {label}: scanned while signed in", bool(alive), "session lost or no authenticated 200s")

    out = ["## Dynamic security checks", "", "| Check | Result |", "|---|---|"]
    for label, ok, detail in rows:
        out.append(f"| {label} | {'pass' if ok else 'FAIL: ' + detail} |")
    headers = dyn.get("5.5_security_headers", {})
    if headers:
        out += ["", "Security headers missing on plain-HTTP loopback (report only):", ""]
        for label, h in sorted(headers.items()):
            out.append(f"- `{label}`: {', '.join(h.get('missing') or []) or 'none'}")
    if zap is not None:
        out += ["", "| ZAP pass | Messages | Alerts by risk |", "|---|---|---|"]
        for label, p in sorted((zap.get("passes") or {}).items()):
            risks = ", ".join(f"{k} {v}" for k, v in sorted((p.get("risk_counts") or {}).items())) or "none"
            out.append(f"| {label} | {p.get('total_messages', 0)} | {risks} |")
    print("\n".join(out))

    if problems:
        for p in problems:
            print(f"::error::{p}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
