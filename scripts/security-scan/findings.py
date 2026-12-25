#!/usr/bin/env python3
"""Writes findings as SARIF for GitHub code scanning, which only maintainers can read.

This repository is public, and so are its job logs, run summaries and artifacts. A finding may be
an unfixed hole, so the nightly scans say in public only how many there are. Stdlib only.
"""

import functools
import hashlib
import json
import os

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
OPENAPI = "apps/web/openapi.json"
# CVSS-like scores that code scanning shows as "High" and "Medium".
HIGH, MEDIUM = 8.0, 5.0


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


def write_sarif(out, tool, rules, found):
    """`rules` maps a rule id to (title, score). Each finding holds rule, subject, file, line, detail.

    One result per rule and subject, with a fingerprint made from both: an alert stays the same
    alert, open or dismissed, from night to night.
    """
    results = {}
    for item in found:
        key = f"{item['rule']} {item['subject']}"
        if key in results:
            continue
        results[key] = {
            "ruleId": item["rule"],
            "level": "error",
            "message": {"text": f"{item['subject']}: {item['detail']}"},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": item["file"]},
                    "region": {"startLine": item["line"]},
                },
            }],
            "partialFingerprints": {
                "primaryLocationLineHash": hashlib.sha256(key.encode()).hexdigest()[:16] + ":1",
            },
        }
    sarif = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": tool, "rules": [
                {
                    "id": rule,
                    "shortDescription": {"text": title},
                    "properties": {"security-severity": str(score), "tags": ["security"]},
                }
                for rule, (title, score) in rules.items()
            ]}},
            "results": list(results.values()),
        }],
    }
    with open(out, "w", encoding="utf-8") as handle:
        json.dump(sarif, handle)
    return len(results)


def public_summary(title, count, tool, lines):
    """The part anyone may read: what ran, and how many results wait where maintainers see them."""
    out = [f"### {title}", "", *lines, ""]
    if count:
        repository = os.environ.get("GITHUB_REPOSITORY", "1lker/openCompliance")
        link = f"https://github.com/{repository}/security/code-scanning?query=is%3Aopen+tool%3A%22{tool.replace(' ', '+')}%22"
        out.append(f"**{count} to review.** Maintainers: open them in the [Security tab]({link}).")
    else:
        out.append("Nothing to review.")
    return "\n".join(out)
