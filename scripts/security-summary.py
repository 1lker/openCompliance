#!/usr/bin/env python3
"""Short, plain run summaries for the security workflows ($GITHUB_STEP_SUMMARY).

  security-summary.py sarif --title T --what W --sarif FILE [--category C]
      One scanner: a verdict, how much is still open in the Security tab, and what to do. Job
      summaries are public here and a finding may be an unfixed hole, so none is named.
  security-summary.py scorecard [--sarif FILE]
      OpenSSF Scorecard: the overall score and one row per check, worst first.

Standard library only. Reads GITHUB_REPOSITORY, GITHUB_REF, GITHUB_SHA, GITHUB_SERVER_URL,
GITHUB_API_URL, GITHUB_TOKEN and GITHUB_STEP_SUMMARY. Without a token, or when the repository's
code scanning API is unavailable (private repository), it summarises the SARIF file alone.
A summary never fails the job: any error is printed as a warning and the step exits 0.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

REPO = os.environ.get("GITHUB_REPOSITORY", "1lker/openCompliance")
SERVER = os.environ.get("GITHUB_SERVER_URL", "https://github.com")
API = os.environ.get("GITHUB_API_URL", "https://api.github.com")
TOKEN = os.environ.get("GITHUB_TOKEN", "")


def write(markdown: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as handle:
            handle.write(markdown.rstrip() + "\n\n")
    else:
        print(markdown)


def get_json(url: str, token: str = "") -> object:
    request = urllib.request.Request(url, headers={"Accept": "application/vnd.github+json", "User-Agent": "security-summary"})
    if token:
        request.add_header("Authorization", f"Bearer {token}")
    with urllib.request.urlopen(request, timeout=30) as response:
        return json.load(response)


def cell(text: object, limit: int = 120) -> str:
    value = " ".join(str(text).split()).replace("|", "\\|")
    return value if len(value) <= limit else value[: limit - 1] + "…"


# ---------------------------------------------------------------------------------------------
# One scanner (SARIF)


def read_sarif(path: str) -> tuple[str, list[str]]:
    """Returns the tool name and the severity of each result."""
    with open(path, encoding="utf-8") as handle:
        sarif = json.load(handle)
    tool, severities = "", []
    for run in sarif.get("runs", []):
        driver = run.get("tool", {}).get("driver", {})
        tool = tool or driver.get("name", "")
        rules = {rule.get("id"): rule for rule in driver.get("rules", [])}
        for result in run.get("results", []):
            rule = rules.get(result.get("ruleId"), {})
            score = rule.get("properties", {}).get("security-severity")
            severity = result.get("level") or rule.get("defaultConfiguration", {}).get("level") or "warning"
            if score is not None:
                value = float(score)
                severity = "critical" if value >= 9 else "high" if value >= 7 else "medium" if value >= 4 else "low"
            severities.append(severity)
    return tool, severities


def is_open_in(alert: dict, category: str, ref: str) -> bool:
    """Whether the alert is open in this category. One alert can stand in several, such as a flaw in
    the images of both architectures, and the list names only the one reported last."""
    def matches(instance: dict) -> bool:
        return (instance.get("category") or "").strip("/") == category

    if matches(alert.get("most_recent_instance") or {}):
        return True
    query = urllib.parse.urlencode({"ref": ref, "per_page": 100})
    instances = get_json(f"{API}/repos/{REPO}/code-scanning/alerts/{alert['number']}/instances?{query}", TOKEN)
    return any(matches(instance) and instance.get("state") == "open" for instance in instances)


def open_alerts(tool: str, category: str | None) -> list[str] | None:
    """The severity of each of this tool's open alerts on this ref, or None when the API is unavailable."""
    if not TOKEN or not tool:
        return None
    ref = os.environ.get("GITHUB_REF", "refs/heads/main")
    alerts: list[dict] = []
    try:
        for page in range(1, 11):
            query = urllib.parse.urlencode({"state": "open", "tool_name": tool, "ref": ref, "per_page": 100, "page": page})
            batch = get_json(f"{API}/repos/{REPO}/code-scanning/alerts?{query}", TOKEN)
            if not batch:
                break
            alerts.extend(batch)
        wanted = (category or "").strip("/")
        if wanted:
            alerts = [alert for alert in alerts if is_open_in(alert, wanted, ref)]
    except (urllib.error.URLError, OSError, ValueError) as error:
        print(f"::warning::Could not list open {tool} alerts: {error}")
        return None
    result = []
    for alert in alerts:
        rule = alert.get("rule") or {}
        result.append(rule.get("security_severity_level") or rule.get("severity") or "warning")
    return result


def summarise_sarif(args: argparse.Namespace) -> None:
    tool, scanned = read_sarif(args.sarif)
    tool = args.tool or tool
    alerts = open_alerts(tool, args.category)
    todo = alerts if alerts is not None else scanned
    serious = [severity for severity in todo if severity in ("critical", "high", "error")]
    if not todo:
        verdict = f"🟢 **{args.title}: nothing to review**"
    elif serious:
        verdict = f"🔴 **{args.title}: {len(serious)} serious, {len(todo)} open in total**"
    else:
        verdict = f"🟡 **{args.title}: {len(todo)} to review, none serious**"

    lines = [f"### {verdict}", f"_{args.what}_", ""]
    if alerts is not None:
        reviewed = max(len(scanned) - len(alerts), 0)
        lines += [
            "| This scan | Count |", "|---|---|",
            f"| Results found | {len(scanned)} |",
            f"| Already reviewed (fixed or dismissed with a reason) | {reviewed} |",
            f"| **Open, needs a decision** | **{len(alerts)}** |", "",
        ]
    else:
        lines += [f"Results in this scan: **{len(scanned)}** (the Security tab was not reachable, so reviewed ones are counted too).", ""]

    if todo:
        link = f"{SERVER}/{REPO}/security/code-scanning?query=" + urllib.parse.quote(f'is:open tool:"{tool}"')
        lines += ["", f"**What to do:** open each one in the [Security tab]({link}). Fix it, or dismiss it there with a reason so it stays quiet."]
    write("\n".join(lines))


# ---------------------------------------------------------------------------------------------
# OpenSSF Scorecard

# What each check means, and what raises it here. Checks not listed fall back to Scorecard's text.
CHECKS = {
    "Binary-Artifacts": ("No compiled binaries are committed.", "Remove committed binaries."),
    "Branch-Protection": ("main cannot be changed without the agreed review and checks.", "Stricter rules (2 approvals, up-to-date branches) cost speed; ours are a deliberate choice."),
    "CI-Tests": ("Pull requests run CI before they merge.", "Keep merging through pull requests with checks."),
    "CII-Best-Practices": ("Holds an OpenSSF Best Practices badge.", "Register the project at bestpractices.dev and fill in the questionnaire."),
    "Code-Review": ("Changes are reviewed by someone else before they merge.", "Approve pull requests before merging; rises as reviewed changes add up."),
    "Contributors": ("Contributors come from several organisations.", "Grows with outside contributors."),
    "Dangerous-Workflow": ("No workflow runs untrusted pull request code with secrets.", "Keep pull_request_target and script injection out of workflows."),
    "Dependency-Update-Tool": ("A bot proposes dependency updates.", "Dependabot is configured."),
    "Fuzzing": ("Parsers are fuzzed.", "The fuzz targets run every night (fuzz.yml)."),
    "License": ("The repository declares an open-source license.", "Keep LICENSE at the root."),
    "Maintained": ("The project is active (and older than 90 days).", "Clears by itself once the repository is 90 days old."),
    "Packaging": ("Releases are published as packages by CI.", "Publish the image and releases from workflows."),
    "Pinned-Dependencies": ("Actions, images and tools are pinned by hash.", "Pin anything flagged by its SHA or digest."),
    "SAST": ("Every change is checked by a static analyser.", "CodeQL scans main, and outside pull requests before they merge; rises as new commits are analysed."),
    "Security-Policy": ("SECURITY.md tells people how to report a vulnerability.", "Keep SECURITY.md current."),
    "Signed-Releases": ("Release assets are signed or carry provenance.", "Attach signatures or provenance to release assets."),
    "Token-Permissions": ("Workflow tokens are read-only unless a job needs more.", "Move write permissions to the single job that needs them."),
    "Vulnerabilities": ("No known vulnerabilities in dependencies.", "Update or patch the flagged dependencies."),
    "Webhooks": ("Webhooks use a secret.", "Set a secret on every webhook."),
}


def scorecard_from_api() -> dict | None:
    """The published result for this commit (it can take a minute to appear)."""
    sha = os.environ.get("GITHUB_SHA", "")
    url = f"https://api.scorecard.dev/projects/github.com/{REPO}"
    for _ in range(12):
        try:
            data = get_json(url)
            if isinstance(data, dict) and data.get("checks") and (not sha or data.get("repo", {}).get("commit") == sha):
                return data
        except (urllib.error.URLError, OSError, ValueError) as error:
            print(f"::notice::Scorecard API not ready: {error}")
        time.sleep(15)
    return None


def scorecard_from_sarif(path: str) -> dict | None:
    """Fallback: the SARIF holds one result per check below 10, with "score is N" in its text."""
    if not path or not os.path.exists(path):
        return None
    with open(path, encoding="utf-8") as handle:
        sarif = json.load(handle)
    checks = []
    for run in sarif.get("runs", []):
        rules = {rule.get("id"): rule for rule in run.get("tool", {}).get("driver", {}).get("rules", [])}
        for result in run.get("results", []):
            rule = rules.get(result.get("ruleId"), {})
            text = result.get("message", {}).get("text", "")
            name = rule.get("name") or result.get("ruleId", "").removesuffix("ID")
            score = None
            if text.startswith("score is "):
                try:
                    score = int(text.split()[2].rstrip(":"))
                except ValueError:
                    pass
            checks.append({"name": name, "score": score if score is not None else -1, "reason": text.split("\n")[0]})
    return {"score": None, "checks": checks} if checks else None


def summarise_scorecard(args: argparse.Namespace) -> None:
    data = scorecard_from_api()
    partial = False
    if data is None:
        data = scorecard_from_sarif(args.sarif)
        partial = True
    viewer = f"https://scorecard.dev/viewer/?uri=github.com/{REPO}"
    if data is None:
        write(f"### ⚪ OpenSSF Scorecard\nNo result to show yet. See [scorecard.dev]({viewer}).")
        return

    score = data.get("score")
    if score is None:
        title = "### OpenSSF Scorecard: checks below 10"
    else:
        mood = "🟢 good" if score >= 7.5 else "🟡 fair" if score >= 5 else "🔴 needs work"
        title = f"### OpenSSF Scorecard: **{score:.1f} / 10** ({mood})"
    lines = [
        title,
        "_Scorecard grades how safely the project is built and released (reviews, pinned dependencies, "
        "token permissions, …), the way an outside security team would before trusting it. "
        f"It is not a scan of the app itself. Full report: [scorecard.dev]({viewer})._",
        "",
        "| | Check | Score | What it means | How to raise it |",
        "|---|---|---|---|---|",
    ]
    checks = sorted(data.get("checks", []), key=lambda check: (check.get("score", -1) < 0, check.get("score", -1)))
    for check in checks:
        name, value = check.get("name", ""), check.get("score", -1)
        meaning, advice = CHECKS.get(name, (cell(check.get("documentation", {}).get("short", "")), ""))
        if value is None or value < 0:
            mark, shown, advice = "⚪", "n/a", "Does not apply yet."
        elif value >= 10:
            mark, shown, advice = "🟢", "10", "—"
        else:
            mark, shown = ("🟡" if value >= 5 else "🔴"), str(value)
        lines.append(f"| {mark} | {name} | {shown} | {meaning} | {advice} |")
    if partial:
        lines += ["", "_The published result was not available yet, so only checks below 10 are listed._"]
    write("\n".join(lines))


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    one = sub.add_parser("sarif")
    one.add_argument("--title", required=True)
    one.add_argument("--what", required=True, help="one line: what the scanner checks")
    one.add_argument("--sarif", required=True)
    one.add_argument("--category", help="code scanning category, when one tool uploads several")
    one.add_argument("--tool", help="code scanning tool name (default: the SARIF driver name)")
    card = sub.add_parser("scorecard")
    card.add_argument("--sarif", default="scorecard.sarif")
    args = parser.parse_args()
    try:
        if args.command == "sarif":
            if not os.path.exists(args.sarif):
                write(f"### ⚪ {args.title}\nThe scan produced no results file.")
            else:
                summarise_sarif(args)
        else:
            summarise_scorecard(args)
    except Exception as error:  # a summary must never fail the scan
        print(f"::warning::Could not write the summary: {error}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
