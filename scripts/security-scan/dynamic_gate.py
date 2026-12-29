#!/usr/bin/env python3
"""Turns the results of the running-app scans into findings, a verdict and a Markdown summary.

Reads the reports of dynamic_check.py, zap_scan.py, attack_check.py and Schemathesis and the app's
log (each when given), and exits 1 when there is a finding:

- a request without a session, with the wrong role or with only a token was let through,
- session cookies lost a flag, or role switch / sign-out stopped revoking the old session,
- a one-time access code could be replayed,
- an upload that must be refused was stored, or a download lost its hardening headers,
- a cross-origin write was accepted (CSRF) or a foreign origin got CORS headers,
- one workspace reached another's records, or a role opened a record its own list leaves out,
- the API answered malformed input with a server error, or any request made the app panic,
- ZAP raised a High-risk alert.

A scan that left no report, lost its session, got no answers or reached far less than usual also
fails: it proves nothing.
Missing HSTS and similar headers are not findings: the target is plain-HTTP loopback, where the app
correctly leaves them out.

With --sarif, the findings go to that file for code scanning and the printed summary only counts
them, because job summaries are public. Without it, the summary lists them. An alert closes by itself
only when the script that raised it ran to its end again without it; panics and faults found by
random input are closed by a person.
"""

import argparse
import json
import os
import re
import sys

from findings import HIGH, MEDIUM, REPO_ROOT, at_operation, public_summary, write_sarif

TOOL = "Running app scan"
# An alert closes when its scan finished without it, so each floor is about five percent below what
# the healthy example of December 2026 reaches, which stands beside it. When a change to the app or the
# example lowers the usual count, lower the floor in the same pull request.
LEAST_ATTACKS = {
    "quiet_before_attack": 1,  # the app's background work had ended before the first picture of the rows
    "own_reads_before": 200,  # 212 lists and settings the attacker reads in its own workspace
    "own_reads_after": 200,  # 212, the same again after the attacks
    "marked_answers": 36,  # 38 answers that show the first workspace its own marker
    "cross_workspace_reached_lookup": 242,  # 256
    "bodies_naming_records": 565,  # 595
    "beyond_own_list": 217,  # 229
}
LEAST_TABLES, LEAST_TABLES_WITH_ROWS = 560, 160  # 591 and 170
# Parameterless reads that the administrator, who may read everything, gets with HTTP 200: 206.
LEAST_ADMINISTRATOR_READS = 195
# The app logs one line per request; the attacks before Schemathesis alone make about 20,000.
LEAST_LOGGED_REQUESTS = 10_000
# "Not set up" is a rare answer in the example (2 of 25,000); a database or app in trouble gives it always.
MOST_UNAVAILABLE = 0.05
# API paths that ZAP reads with HTTP 200, signed out and as each example role: 12, 153, 30, 23 and 23.
LEAST_ZAP_READS = {"unauth": 11, "operator": 145, "reviewer": 28, "tester": 21, "participant": 21}
LEAST_ZAP_MESSAGES = 1_600  # 1,700 in each of these passes
# Share of ZAP's own reads that the app has to answer: all of them on the healthy example.
LEAST_ZAP_ANSWERED = 0.95
# Share of the API's operations that malformed input has to reach.
LEAST_OPERATIONS_TESTED = 0.9
# Share of the random requests that the app took, refused for their content or found no record for: 74 to
# 79% on the healthy example. A member who lost the role or the session gets 401 or 403 for nearly all.
LEAST_INPUT_JUDGED = 0.5
LOGGED_REQUEST = re.compile(r"HTTP request completed.* status=(\d{3})\b")
# What Rust writes when code panics; the request gets no answer.
PANIC = re.compile(r"panicked at (\S+?):(\d+):\d+:\s*(.*)")

# The part of Schemathesis's text output that names what it could not carry through, and in it the
# operations, each centred in a line of underscores.
TOOL_ERRORS = re.compile(r"^=+ ERRORS =+$(.*?)(?=^=+ [A-Z]+ =+$|\Z)", re.MULTILINE | re.DOTALL)
TOOL_ERROR_OPERATION = re.compile(r"^_+ ([A-Z]+ /\S*) _+$", re.MULTILINE)
# GitHub cuts long alert texts; the start of an error is enough to repeat it.
TOOL_ERROR_TEXT_MAX = 4_000
# When operations share an alert, the start of the first error says what kind it is and leaves room for their names.
SHARED_ERROR_TEXT_MAX = 300
# Somebody has to close each of these alerts, so more operations than this share one.
MOST_TOOL_ERROR_ALERTS = 20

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
    "tool-error": ("A random request could not be carried through", MEDIUM),
}


def answered(items):
    """Without the requests that got no answer: the gaps count those."""
    return [item for item in items if item["status"]]


def dynamic_findings(dyn):
    found = []

    def add(rule, detail, method="GET", path="/api/session"):
        found.append({"rule": rule, "detail": detail, **at_operation(method, path)})

    auth = dyn["5.1_auth_and_session"]
    for item in answered(auth["unauth_failures"]):
        add("session-required", f"HTTP {item['status']} with {item['mode']}", item["method"], item["path"])
    for item in answered(auth["duplicate_cookie_failures"]):
        add("session-required", f"HTTP {item['status']} with two session cookies", "GET", item["path"])
    for item in answered(auth["token_route_session_failures"]):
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
        for item in answered(result.get("disallowed_failures") or []):
            add("role-required", f"HTTP {item['status']} for {name}, where {item['cap']} is required", item["method"], item["path"])
    if not all(replay.get("ok") for replay in rbac["one_time_code_replay"]):
        add("session-handling", "a one-time access code worked twice", "PUT")

    files = dyn["5.4_uploads_and_downloads"]
    for name, status in files["upload_cases"].items():
        if not int(status):
            continue
        if (name.startswith("neg_") and not 400 <= int(status) < 500) or (name.startswith("valid_") and int(status) != 201):
            add("file-handling", f"upload case {name} answered HTTP {status}", name, "/api/documents")
    for name, result in files["download_header_checks"].items():
        if not (result["status"] and result["unauth_status"]):
            continue
        if result.get("unauth_status") != 401 or not all((result.get("headers") or {}).values()):
            add("file-handling", f"{name} lost a header or answered without a session: {json.dumps(result)}", name, "/api/documents")

    for item in answered(dyn["5.6_csrf_origin_protection"]["failures"]):
        add("cross-origin", f"HTTP {item['status']} with {item['case']}", item["method"], item["path"])
    for item in dyn["5.7_cors_policy"]["failures"]:
        add("cross-origin", f"CORS headers for {item['origin']}", item["method"], item["path"])
    return found


def dynamic_lines(dyn):
    return [f"- {dyn['openapi_operations_total']} API operations, each without a session and with every role that may not call it"]


def dynamic_gaps(dyn):
    """Checks that did not run, so their silence proves nothing."""
    rbac = dyn["5.2_rbac_and_presets"]
    gaps = [
        f"role matrix for {name}"
        for name, result in {**rbac["example_roles"], **rbac["narrow_presets"]}.items()
        if result.get("skipped") or not result.get("disallowed_checked")
    ]
    if rbac["example_roles"]["example-operator"].get("allowed_parameterless_get_200", 0) < LEAST_ADMINISTRATOR_READS:
        gaps.append("the administrator's own reads")
    if not rbac["one_time_code_replay"]:
        gaps.append("one-time code replay")
    for key, label in (("5.6_csrf_origin_protection", "cross-origin writes"), ("5.7_cors_policy", "CORS")):
        if not dyn[key]["probes"]:
            gaps.append(label)
    return gaps


def zap_findings(zap):
    """One finding per role and kind of alert, so that a new kind never lands on a dismissed one."""
    return [
        {
            "rule": "zap-high",
            "place": name,
            "detail": f"{name} (High, {alert['count']} times), for example at {alert['place']}; "
            "run scripts/security-scan.sh --area 5 to see all",
            **at_operation("ZAP", label),
        }
        for label, result in zap["passes"].items()
        for name, alert in result["high_alerts"].items()
    ]


def zap_lines(zap):
    return [f"- {sum(p['total_messages'] for p in zap['passes'].values())} answers read by OWASP ZAP"]


def zap_gaps(zap):
    def looked(label, least):
        result = zap["passes"].get(label)
        return (
            result is not None
            and result["api_200_count"] >= least
            and result["total_messages"] >= LEAST_ZAP_MESSAGES
            and result["reads_answered"] >= LEAST_ZAP_ANSWERED * result["reads_tried"]
            and result["unread_answers"] == 0
            and (label == "unauth" or (result["session_alive_before"] and result["session_alive_after"]))
        )

    return [f"ZAP as {label}" for label, least in LEAST_ZAP_READS.items() if not looked(label, least)]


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


def tool_error_findings(api, output):
    """Requests that Schemathesis could not carry through, such as one that got no answer in time.

    The JSON report only counts them. Its text output names the operation and the request, so that part
    goes into private alerts: one per operation, which stays the same alert however the mix changes.
    When very many fail, the app was in trouble as a whole, and one alert lists them."""
    if not api["errors"]:
        return []
    kinds = ", ".join(f"{error['title']} ({error['count']})" for error in api["errors"])
    section = TOOL_ERRORS.search(output)
    _, *parts = TOOL_ERROR_OPERATION.split(section[1] if section else "")
    texts = dict(zip(parts[::2], parts[1::2]))
    if not 0 < len(texts) <= MOST_TOOL_ERROR_ALERTS:
        named = "The text output names no operation"
        if texts:
            first = " ".join(next(iter(texts.values())).split())[:SHARED_ERROR_TEXT_MAX]
            named = f"The first error: {first}. {len(texts)} operations: {', '.join(texts)}"
        return [{
            "rule": "tool-error",
            "detail": f"{kinds}. Schemathesis seed {api['seed']}. {named}",
            **at_operation("Schemathesis", "errors"),
        }]
    return [
        {
            "rule": "tool-error",
            "detail": f"Schemathesis seed {api['seed']}. {text.strip()[:TOOL_ERROR_TEXT_MAX]}",
            **at_operation(*operation.split(" ", 1)),
        }
        for operation, text in texts.items()
    ]


def attack_lines(attack):
    counts = attack["counts"]
    return [
        f"- {counts.get('cross_workspace', 0)} routes with a record of another workspace, "
        f"{counts.get('bodies_naming_records', 0)} request bodies naming one, {attack['tables_compared']} tables compared",
        f"- {counts.get('beyond_own_list', 0)} tries to open a record that the role's own list leaves out",
        f"- not reached for lack of an example record: {len(attack['uncovered'])} routes",
    ]


def attack_gaps(attack):
    counts = attack["counts"]
    gaps = [f"access attacks ({name})" for name, least in LEAST_ATTACKS.items() if counts.get(name, 0) < least]
    if attack["tables_compared"] < LEAST_TABLES or attack["tables_with_rows"] < LEAST_TABLES_WITH_ROWS:
        gaps.append("access attacks (tables)")
    return gaps


def judged_share(api):
    """Share of the random requests that the app took, refused for their content or found no record for."""
    judged = sum(
        outcomes[name]
        for phases in api["valid_rates"].values()
        for outcomes in phases.values()
        for name in ("accepted", "rejected", "conflicts", "unreachable")
    )
    return judged / max(1, api["test_cases"]["generated"])


def api_lines(api):
    operations = api["operations"]
    return [
        f"- {api['test_cases']['generated']} malformed or random requests to {operations['tested']} of "
        f"{operations['selected']} operations, {judged_share(api):.0%} of them judged by their content"
    ]


def api_gaps(api):
    """Each reason by its own name, because the public summary shows no more than that."""
    tested, selected = api["operations"]["tested"], api["operations"]["selected"]
    gaps = []
    if not selected or tested < LEAST_OPERATIONS_TESTED * selected:
        gaps.append("malformed input (too few operations reached)")
    if judged_share(api) < LEAST_INPUT_JUDGED:
        gaps.append("malformed input (too few requests judged by their content)")
    if api["errors"]:
        gaps.append("malformed input (requests that Schemathesis could not carry through)")
    return gaps


def log_gaps(log):
    """An app that logged little, or mostly said 503, was not really attacked."""
    statuses = LOGGED_REQUEST.findall(log)
    if len(statuses) < LEAST_LOGGED_REQUESTS:
        return ["the app's log"]
    return ["an app that was mostly unavailable"] if statuses.count("503") > MOST_UNAVAILABLE * len(statuses) else []


def panic_findings(log):
    """Each place in the code that panicked while the scans ran."""
    found = []
    for file, line, message in PANIC.findall(log):
        ours = os.path.exists(os.path.join(REPO_ROOT, file))
        place = {"file": file, "line": int(line)} if ours else {"file": "Cargo.lock", "line": 1}
        found.append({"rule": "panic", "subject": f"{file}:{line}", "detail": message or "no message", **place})
    return found


def read_text(path):
    """The file's text, or nothing when a scan that broke off left no such file."""
    if not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8", errors="replace") as handle:
        return handle.read()


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("dynamic")
    parser.add_argument("--zap")
    parser.add_argument("--attack")
    parser.add_argument("--api")
    parser.add_argument("--app-log")
    parser.add_argument("--sarif", help="write the findings here and only count them in the summary")
    args = parser.parse_args()
    found, gaps, did, finished = [], [], [], []

    log = read_text(args.app_log) if args.app_log else ""
    panics = panic_findings(log)
    found += panics
    app_gaps = log_gaps(log) if args.app_log else []
    gaps += app_gaps

    def take(scan, path, name, findings_of, gaps_of, lines_of):
        """Reads one script's report. Only a script without a gap is `finished`: its findings of
        earlier nights that it no longer has are fixed."""
        try:
            with open(path, encoding="utf-8") as handle:
                report = json.load(handle)
            found.extend({**item, "scan": scan} for item in findings_of(report))
            missing, lines = gaps_of(report), lines_of(report)
        except (OSError, ValueError, LookupError, TypeError, AttributeError):
            gaps.append(f"{name} (no usable report)")
            return
        gaps.extend(missing)
        did.extend(lines)
        if not missing and not app_gaps and not report.get("unanswered"):
            finished.append(scan)
        # A panic leaves its request unanswered and is a finding already.
        if report.get("unanswered") and not panics:
            gaps.append(f"{name} (requests that got no answer)")

    take("checks", args.dynamic, "session and role checks", dynamic_findings, dynamic_gaps, dynamic_lines)
    if args.attack:
        take("access", args.attack, "access attacks", attack_findings, attack_gaps, attack_lines)
    if args.api:
        # Random input: a night that misses a fault does not show that it is gone.
        def input_findings(api):
            return api_findings(api) + tool_error_findings(api, output)

        output = read_text(os.path.join(os.path.dirname(args.api), "output.txt"))
        take("input", args.api, "malformed input", input_findings, api_gaps, api_lines)
        finished = [scan for scan in finished if scan != "input"]
    if args.zap:
        take("zap", args.zap, "OWASP ZAP", zap_findings, zap_gaps, zap_lines)

    if args.sarif:
        count = write_sarif(args.sarif, TOOL, "running-app", RULES, found, finished)
    else:
        count = len(found)
        did += ["", *(f"- FINDING {item['rule']}: {item['subject']}: {item['detail']}" for item in found)]
    if gaps:
        did += ["", f"**Did not run as intended:** {', '.join(gaps)}."]
    print(public_summary("Running app: sessions, roles, workspaces, malformed input", count, TOOL, did, complete=not gaps))
    return 1 if found or gaps else 0


if __name__ == "__main__":
    sys.exit(main())
