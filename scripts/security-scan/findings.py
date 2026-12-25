#!/usr/bin/env python3
"""Findings as SARIF, and their upload to GitHub code scanning, which only maintainers can read.

    findings.py upload SARIF

This repository is public, and so are its job logs, run summaries and artifacts. A finding may be
an unfixed hole, so the nightly scans say in public only how many there are. The upload goes to the
API and not through github/codeql-action/upload-sarif, which prints warnings with the file, line and
fingerprint of a result into the job log. Stdlib only.
"""

import base64
import functools
import gzip
import hashlib
import http.client
import json
import os
import sys
import time
import urllib.error
import urllib.request

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OPENAPI = "apps/web/openapi.json"
# CVSS-like scores that code scanning shows as "High" and "Medium".
HIGH, MEDIUM = 8.0, 5.0
# How often and how long to ask whether GitHub has read the upload.
POLL_SECONDS, POLL_TIMES = 5, 36
API_TIMEOUT_SECONDS = 60
# The most runs GitHub reads from one upload.
RUNS_MAX = 20


@functools.cache
def path_lines():
    """The line on which each API path stands in the contract."""
    lines = {}
    with open(os.path.join(REPO_ROOT, OPENAPI), encoding="utf-8") as handle:
        for number, line in enumerate(handle, 1):
            if line.startswith('    "/'):
                lines[line.split('"')[1]] = number
    return lines


def at_operation(method, path):
    """A finding on an API route. A path outside the contract points at the file's first line."""
    return {"subject": f"{method} {path}", "file": OPENAPI, "line": path_lines().get(path, 1)}


def write_sarif(out, tool, category, rules, found, finished=()):
    """Writes the findings and returns their number.

    `rules` maps a rule id to (title, score). Each finding holds rule, subject, file, line, detail,
    and may hold `place`, where a subject can have several faults, and `scan`, the script it is from.
    Rule, subject and place make the fingerprint: an alert stays the same alert, open or
    dismissed, from night to night, and a new fault never lands on a dismissed one.

    GitHub closes an alert as fixed once a newer upload of the same category lacks it. So only a scan
    named in `finished`, which looked everywhere again, has a category that each night replaces.
    Every other finding gets a category of its own, which nothing replaces: a person closes it.
    """
    runs = {f"{category}-{scan}": [] for scan in finished}
    seen = set()
    for item in found:
        key = " ".join(filter(None, (item["rule"], item["subject"], item.get("place"))))
        if key in seen:
            continue
        seen.add(key)
        digest = hashlib.sha256(key.encode()).hexdigest()[:16]
        own = item.get("scan") in finished
        runs.setdefault(f"{category}-{item['scan']}" if own else f"{category}-found-{digest}", []).append({
            "ruleId": item["rule"],
            "level": "error",
            "message": {"text": f"{item['subject']}: {item['detail']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["file"]},
                    "region": {"startLine": item["line"]},
                },
            }],
            "partialFingerprints": {"primaryLocationLineHash": f"{digest}:1"},
        })
    driver = {"name": tool, "rules": [
        {
            "id": rule,
            "shortDescription": {"text": title},
            "properties": {"security-severity": str(score), "tags": ["security"]},
        }
        for rule, (title, score) in rules.items()
    ]}
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {"tool": {"driver": driver}, "automationDetails": {"id": f"{name}/"}, "results": results}
            for name, results in runs.items()
        ],
    }
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(sarif, handle)
    return len(seen)


def public_summary(title, count, tool, lines, complete=True):
    """The part anyone may read: what ran, and how many results wait where maintainers see them."""
    out = [f"### {title}", "", *lines, ""]
    if count:
        repository = os.environ.get("GITHUB_REPOSITORY", "1lker/openCompliance")
        link = f"https://github.com/{repository}/security/code-scanning?query=is%3Aopen+tool%3A%22{tool.replace(' ', '+')}%22"
        out.append(f"**{count} to review.** Maintainers: open them in the [Security tab]({link}).")
    else:
        out.append("Nothing to review." if complete else "Nothing found, but part of the scan is missing.")
    return "\n".join(out)


def send(sarif):
    """Sends one SARIF document and waits until GitHub has read it. Returns the state it ended in,
    which names an HTTP status or a kind of error and nothing of the content."""
    base = f"{os.environ['GITHUB_API_URL']}/repos/{os.environ['GITHUB_REPOSITORY']}/code-scanning/sarifs"

    def call(url, body=None):
        request = urllib.request.Request(url, data=body and json.dumps(body).encode(), headers={
            "Accept": "application/vnd.github+json",
            "Authorization": f"Bearer {os.environ['GITHUB_TOKEN']}",
        })
        with urllib.request.urlopen(request, timeout=API_TIMEOUT_SECONDS) as response:
            return json.load(response)

    try:
        sent = call(base, {
            "commit_sha": os.environ["GITHUB_SHA"],
            "ref": os.environ["GITHUB_REF"],
            "sarif": base64.b64encode(gzip.compress(json.dumps(sarif).encode())).decode(),
        })
        for _ in range(POLL_TIMES):
            state = call(f"{base}/{sent['id']}")["processing_status"]
            if state != "pending":
                break
            time.sleep(POLL_SECONDS)
        return state
    except urllib.error.HTTPError as error:
        return f"HTTP {error.code}"
    except (OSError, http.client.HTTPException, ValueError, KeyError) as error:
        return type(error).__name__


def upload(path):
    with open(path, encoding="utf-8") as handle:
        sarif = json.load(handle)
    runs = sarif["runs"]
    parts = [{**sarif, "runs": runs[at:at + RUNS_MAX]} for at in range(0, len(runs), RUNS_MAX)]
    failed = sorted({state for part in parts if (state := send(part)) != "complete"})
    if failed:
        print(f"::error::Code scanning did not take all results ({', '.join(failed)}). Run the scan again.")
        return 1
    print("Code scanning has the results.")
    return 0


if __name__ == "__main__":
    if len(sys.argv) != 3 or sys.argv[1] != "upload":
        raise SystemExit(__doc__)
    sys.exit(upload(sys.argv[2]))
