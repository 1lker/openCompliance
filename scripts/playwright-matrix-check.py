#!/usr/bin/env python3
"""Compare two Playwright JSON reports of the web tests: one from before a change to the @matrix tags, one after.

    python3 scripts/playwright-matrix-check.py BEFORE.json AFTER.json

Each argument is a pw.json written by `playwright test --reporter=json`. An argument may name several reports
separated by commas (for example the full check and a run of the other projects); their projects are merged.
Only projects present on both sides are compared, and both sides must include chromium-1440, which runs every test.

It prints:
  1. the runs per project before and after (a run is a test that was not skipped);
  2. every test that ran somewhere before and nowhere after, which must be empty;
  3. every test that ran in a project other than chromium-1440 (a narrow width or WebKit) before and no longer
     does after, with the projects it left, and the ones where it failed before (a result that may depend on
     the width or the engine, so the test should carry the tag).

Exit status: 0 when list 2 is empty, 1 when it is not, 2 for a usage error, an unreadable report or a missing chromium-1440.
"""
import json
import sys
from collections import Counter, defaultdict

FULL_PROJECT = "chromium-1440"


def tests_of(report_path):
    """Return {project: {test key: status}} for one report. A test key is (file, describe path and title, nth)."""
    with open(report_path, encoding="utf8") as handle:
        report = json.load(handle)
    out = defaultdict(dict)
    seen = Counter()

    def walk(suite, path):
        here = path + ([suite["title"]] if suite.get("title") and not suite.get("file") == suite.get("title") else [])
        for spec in suite.get("specs", []):
            name = " › ".join(here + [spec["title"]])
            for test in spec.get("tests", []):
                project = test["projectName"]
                seen[(project, spec["file"], name)] += 1
                key = (spec["file"], name, seen[(project, spec["file"], name)])
                out[project][key] = test["status"]
        for child in suite.get("suites", []):
            walk(child, here)

    for top in report.get("suites", []):
        walk(top, [])
    return out


def load(argument):
    merged = defaultdict(dict)
    for path in argument.split(","):
        for project, tests in tests_of(path).items():
            clash = set(merged[project]) & set(tests)
            if clash:
                print(f"note: {len(clash)} tests of {project} appear in more than one report of {argument}; the first is kept")
            for key, status in tests.items():
                merged[project].setdefault(key, status)
    return merged


def ran(status):
    return status != "skipped"


def project_order(name):
    engine, _, width = name.rpartition("-")
    return (engine, int(width) if width.isdigit() else 0)


def show(key):
    return f"{key[0]} › {key[1]}"


def main(argv):
    if len(argv) != 3:
        print(__doc__)
        return 2
    try:
        before, after = load(argv[1]), load(argv[2])
    except (OSError, ValueError, KeyError) as error:
        print(f"cannot read a report: {error}")
        return 2
    projects = sorted(set(before) & set(after), key=project_order)
    if not projects:
        print("the two reports share no project")
        return 2
    if FULL_PROJECT not in projects:
        print(f"both reports must include {FULL_PROJECT}, which runs every test; without it every untagged test would look as if it stopped running")
        return 2
    for side, name in ((before, "before"), (after, "after")):
        extra = sorted(set(side) - set(projects))
        if extra:
            print(f"note: {name} also has {', '.join(extra)}, which the other report lacks; not compared")

    print("Runs per project (a run is a test that was not skipped)\n")
    print("| project | before: runs | before: skipped | after: runs | after: skipped |")
    print("| --- | ---: | ---: | ---: | ---: |")
    totals = [0, 0, 0, 0]
    for project in projects:
        counts = [
            sum(1 for s in before[project].values() if ran(s)),
            sum(1 for s in before[project].values() if not ran(s)),
            sum(1 for s in after[project].values() if ran(s)),
            sum(1 for s in after[project].values() if not ran(s)),
        ]
        totals = [a + b for a, b in zip(totals, counts)]
        print(f"| {project} | " + " | ".join(str(n) for n in counts) + " |")
    print("| total | " + " | ".join(str(n) for n in totals) + " |")

    ran_before = defaultdict(set)
    ran_after = defaultdict(set)
    for project in projects:
        for key, status in before[project].items():
            if ran(status):
                ran_before[key].add(project)
        for key, status in after[project].items():
            if ran(status):
                ran_after[key].add(project)

    stopped = sorted(key for key in ran_before if not ran_after.get(key))
    print(f"\nRan somewhere before and nowhere after (must be empty): {len(stopped)}")
    for key in stopped:
        print(f"- {show(key)} (ran in {', '.join(sorted(ran_before[key], key=project_order))})")

    left = sorted(
        (key, sorted((ran_before[key] - ran_after.get(key, set())) - {FULL_PROJECT}, key=project_order))
        for key in ran_before
        if (ran_before[key] - ran_after.get(key, set())) - {FULL_PROJECT}
    )
    print(f"\nRan in a narrow or WebKit project before and no longer does: {len(left)}")
    for key, gone in left:
        failed = [project for project in gone if before[project][key] == "unexpected"]
        note = f"; failed there before: {', '.join(failed)}, so its result may depend on the width or the engine" if failed else ""
        print(f"- {show(key)} (left {', '.join(gone)}{note})")

    return 1 if stopped else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
