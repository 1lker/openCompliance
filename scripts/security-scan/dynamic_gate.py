#!/usr/bin/env python3
"""Turns the results of the running-app scans into findings, a verdict and a Markdown summary.

Reads the reports of dynamic_check.py (required), zap_scan.py, attack_check.py and Schemathesis
(each when given) and the app's log, and exits 1 when there is a finding:

- a request without a session, with the wrong role or with only a token was let through,
- session cookies lost a flag, or role switch / sign-out stopped revoking the old session,
- a one-time access code could be replayed,
- an upload that must be refused was stored, or a download lost its hardening headers,
- a cross-origin write was accepted (CSRF) or a foreign origin got CORS headers,
- one workspace reached another's records, or a role opened a record its own list leaves out,
- the API answered malformed input with a server error, or any request made the app panic,
- ZAP raised a High-risk alert.

A scan that lost its session or tried far less than usual also fails: it proves nothing.
Missing HSTS and similar headers are not findings: the target is plain-HTTP loopback, where the app
correctly leaves them out.

With --sarif, the findings go to that file for code scanning and the printed summary only counts
them, because job summaries are public. Without it, the summary lists them.
"""

import argparse
import json
import os
import re
import sys

from findings import HIGH, MEDIUM, REPO_ROOT, at_operation, public_summary, write_sarif

TOOL = "Running app scan"
# Below these counts most of the attack did not happen; a usual night makes about 310, 600 and 1,000.
LEAST_ATTACKS = {"cross_workspace": 200, "bodies_naming_records": 400, "beyond_own_list": 500}
# Share of the API's operations that malformed input has to reach.
LEAST_OPERATIONS_TESTED = 0.9
# What Rust writes when code panics; the request gets no answer.
PANIC = re.compile(r"panicked at (\S+?):(\d+):\d+:\s*(.*)")

RULES = {
    "session-required": ("A route answered without a valid session", HIGH),
    "session-handling": ("A session or access code outlived its end, or its cookie lost a flag", HIGH),
    "role-required": ("A route let the wrong role through", HIGH),
    "cross-origin": ("A request from another site was accepted", HIGH),
    "file-handling": ("An upload or download check failed", MEDIUM),
    "other-workspace-record": ("Another workspace can tell that a record exists, or open it", HIGH),
    "other-workspace-claim": ("A request that names another workspace was accepted", HIGH),
    "other-workspace-text": ("Text of one workspace's record reached another workspace", HIGH),
    "other-workspace-write": ("One workspace's member changed another workspace's rows", HIGH),
    "record-beyond-role": ("A role opened a record its own list leaves out", HIGH),
    "server-error": ("Malformed input caused a server error", MEDIUM),
    "panic": ("A request made the app panic", MEDIUM),
    "zap-high": ("OWASP ZAP raised a High-risk alert", HIGH),
}


def dynamic_findings(dyn):
    found = []

    def add(rule, detail, method="GET", path="/api/session"):
        found.append({"rule": rule, "detail": detail, **at_operation(method, path)})

    auth = dyn["5.1_auth_and_session"]
    for item in auth["unauth_failures"]:
        add("session-required", f"HTTP {item['status']} with {item['mode']}", item["method"], item["path"])
    for item in auth["duplicate_cookie_failures"]:
        add("session-required", f"HTTP {item['status']} with two session cookies", "GET", item["path"])
    for item in auth["token_route_session_failures"]:
        add("session-required", f"HTTP {item['status']} for a browser session on a token route", item["method"], item["path"])
    for key, method, path, detail in (
        ("cookie_flags_ok", "POST", "/api/session", "the session cookie lost a flag or lives too long"),
        ("role_switch_revokes_old_token", "POST", "/api/example/session", "a role switch left the old session valid"),
        ("signout_revokes_token", "DELETE", "/api/session", "sign-out left the session valid"),
        ("metrics_disabled_404", "GET", "/metrics", "metrics answered although they are off"),
    ):
        if auth[key] is not True:
            add("session-handling", detail, method, path)

    rbac = dyn["5.2_rbac_and_presets"]
    for name, result in {**rbac["example_roles"], **rbac["narrow_presets"]}.items():
        for item in result.get("disallowed_failures") or []:
            add("role-required", f"HTTP {item['status']} for {name}, where {item['cap']} is required", item["method"], item["path"])
    if not all(replay.get("ok") for replay in rbac["one_time_code_replay"]):
        add("session-handling", "a one-time access code worked twice", "PUT")

    files = dyn["5.4_uploads_and_downloads"]
    for name, status in files["upload_cases"].items():
        if (name.startswith("neg_") and not 400 <= int(status) < 500) or (name.startswith("valid_") and int(status) != 201):
            add("file-handling", f"upload case {name} answered HTTP {status}", name, "/api/documents")
    for name, result in files["download_header_checks"].items():
        if result.get("unauth_status") != 401 or not all((result.get("headers") or {}).values()):
            add("file-handling", f"{name} lost a header or answered without a session: {json.dumps(result)}", name, "/api/documents")

    for item in dyn["5.6_csrf_origin_protection"]["failures"]:
        add("cross-origin", f"HTTP {item['status']} with {item['case']}", item["method"], item["path"])
    for item in dyn["5.7_cors_policy"]["failures"]:
        add("cross-origin", f"CORS headers for {item['origin']}", item["method"], item["path"])
    return found


def dynamic_gaps(dyn):
    """Checks that did not run, so their silence proves nothing."""
    rbac = dyn["5.2_rbac_and_presets"]
    gaps = [
        f"role matrix for {name}"
        for name, result in {**rbac["example_roles"], **rbac["narrow_presets"]}.items()
        if result.get("skipped") or not result.get("disallowed_checked")
    ]
    if not rbac["one_time_code_replay"]:
        gaps.append("one-time code replay")
    for key, label in (("5.6_csrf_origin_protection", "cross-origin writes"), ("5.7_cors_policy", "CORS")):
        if not dyn[key]["probes"]:
            gaps.append(label)
    return gaps


def zap_findings(zap):
    return [
        {"rule": "zap-high", "detail": f"{count} High alerts; run scripts/security-scan.sh --area 5 to see them", **at_operation("ZAP", label)}
        for label, result in zap["passes"].items()
        if (count := int(result["risk_counts"].get("High", 0)))
    ]


def zap_gaps(zap):
    return [
        f"ZAP as {label}"
        for label, result in zap["passes"].items()
        if label != "unauth"
        and not (result["session_alive_before"] and result["session_alive_after"] and result["authenticated_200_ok"])
    ]


def attack_findings(attack):
    return [
        {"rule": item["rule"], "detail": item["detail"], **at_operation(item["method"], item["path"])}
        for item in attack["findings"]
    ]


def api_findings(api):
    """Schemathesis's JSON report, which names the operations of each kind of failure."""
    return [
        {
            "rule": "server-error",
            "detail": f"{failure['title']}. Reproduce with Schemathesis seed {api['seed']}, see docs/security-scans.md",
            **at_operation(*operation.split(" ", 1)),
        }
        for failure in api["failures"]
        for operation in failure["operations"]
    ]


def panic_findings(log):
    """Each place in the code that panicked while the scans ran."""
    found = []
    for file, line, message in PANIC.findall(log):
        ours = os.path.exists(os.path.join(REPO_ROOT, file))
        place = {"file": file, "line": int(line)} if ours else {"file": "Cargo.lock", "line": 1}
        found.append({"rule": "panic", "subject": f"{file}:{line}", "detail": message or "no message", **place})
    return found


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dynamic")
    parser.add_argument("--zap")
    parser.add_argument("--attack")
    parser.add_argument("--api")
    parser.add_argument("--app-log")
    parser.add_argument("--sarif", help="write the findings here and only count them in the summary")
    args = parser.parse_args()

    def load(path):
        with open(path, encoding="utf-8") as handle:
            return json.load(handle)

    dyn = load(args.dynamic)
    found, gaps = dynamic_findings(dyn), dynamic_gaps(dyn)
    did = [f"- {dyn['openapi_operations_total']} API operations, each without a session and with every role that may not call it"]
    if args.attack:
        attack = load(args.attack)
        counts = attack["counts"]
        found += attack_findings(attack)
        gaps += [f"access attacks ({name})" for name, least in LEAST_ATTACKS.items() if counts.get(name, 0) < least]
        did += [
            f"- {counts.get('cross_workspace', 0)} routes with a record of another workspace, "
            f"{counts.get('bodies_naming_records', 0)} request bodies naming one, {attack['tables_compared']} tables compared",
            f"- {counts.get('beyond_own_list', 0)} tries to open a record that the role's own list leaves out",
            f"- not reached for lack of an example record: {len(attack['uncovered'])} routes",
        ]
    panics = []
    if args.app_log:
        with open(args.app_log, encoding="utf-8", errors="replace") as handle:
            panics = panic_findings(handle.read())
        found += panics
    if args.api:
        api = load(args.api)
        found += api_findings(api)
        tested, selected = api["operations"]["tested"], api["operations"]["selected"]
        if tested < LEAST_OPERATIONS_TESTED * selected or (api["errors"] and not panics):
            gaps.append("malformed input")
        did.append(f"- {api['test_cases']['generated']} malformed or random requests to {tested} operations")
    if args.zap:
        zap = load(args.zap)
        found += zap_findings(zap)
        gaps += zap_gaps(zap)
        did.append(f"- {sum(p['total_messages'] for p in zap['passes'].values())} answers read by OWASP ZAP")

    if args.sarif:
        count = write_sarif(args.sarif, TOOL, RULES, found)
    else:
        count = len(found)
        did += ["", *(f"- FINDING {item['rule']}: {item['subject']}: {item['detail']}" for item in found)]
    if gaps:
        did += ["", f"**Did not run as intended:** {', '.join(gaps)}."]
    print(public_summary("Running app: sessions, roles, workspaces, malformed input", count, TOOL, did))
    return 1 if found or gaps else 0


if __name__ == "__main__":
    sys.exit(main())
