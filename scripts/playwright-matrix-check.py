#!/usr/bin/env python3
"""Compare two Playwright JSON reports of the web tests: one from before a change to the @matrix tags, one after.

    scripts/playwright-matrix-check.py [--projects NAME[,NAME...]] BEFORE.json AFTER.json

Each argument is a pw.json written by `playwright test --reporter=json`. An argument may name several reports
separated by commas (for example the full check and a run of the other projects); their projects are merged.
Both sides must include chromium-1440, which runs every test.

The projects compared are the ones that ran tests in BEFORE. A project that ran tests there and runs none in
AFTER (a typo in a `grep`, or the last tagged test of a spec removed) is an error, not something to skip. When
the two reports ran different projects on purpose, name the ones to compare with --projects; each of them must
have tests on both sides.

It prints:
  1. the runs per project before and after (a run is a test that was not skipped);
  2. every project that ran tests before and none after, which must be empty;
  3. every test that ran somewhere before and nowhere after, which must be empty;
  4. every test that ran in a project other than chromium-1440 (a narrow width or WebKit) before and no longer
     does after, with the projects it left, and the ones where it failed or was flaky before (a result that may
     depend on the width or the engine, so the test should carry the tag).

Exit status: 0 when lists 2 and 3 are empty, 1 when one is not, 2 for a usage error, an unreadable report, a
missing chromium-1440 or a named project that has no tests before.
"""
import argparse
import json
import sys
from collections import Counter, defaultdict

FULL_PROJECT = "chromium-1440"


def tests_of(report_path):
    """Return ({project: {test key: status}}, {declared project names}) for one report.

    A test key is (file, describe path and title, nth). A project that matched no test is declared in the report's
    config but has no suite, so it shows up only in the second value.
    """
    with open(report_path, encoding="utf8") as handle:
        report = json.load(handle)
    declared = {project["name"] for project in report.get("config", {}).get("projects", []) if "name" in project}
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
    return out, declared


def load(argument):
    """Return ({project: {test key: status}}, {declared project names}) for one argument, its reports merged."""
    merged = defaultdict(dict)
    declared = set()
    for path in argument.split(","):
        tests_by_project, names = tests_of(path)
        declared |= names
        for project, tests in tests_by_project.items():
            clash = set(merged[project]) & set(tests)
            if clash:
                print(f"note: {len(clash)} tests of {project} appear in more than one report of {argument}; the first is kept")
            for key, status in tests.items():
                merged[project].setdefault(key, status)
    return merged, declared


def ran(status):
    return status != "skipped"


def project_order(name):
    engine, _, width = name.rpartition("-")
    return (engine, int(width) if width.isdigit() else 0)


def show(key):
    return f"{key[0]} › {key[1]}"


def main(argv):
    parser = argparse.ArgumentParser(usage="scripts/playwright-matrix-check.py [--projects NAME[,NAME...]] BEFORE.json AFTER.json",
                                     add_help=False)
    parser.add_argument("before")
    parser.add_argument("after")
    parser.add_argument("--projects", default=None)
    try:
        args = parser.parse_args(argv[1:])
    except SystemExit:
        print(__doc__)
        return 2
    try:
        (before, _), (after, after_declared) = load(args.before), load(args.after)
    except (OSError, ValueError, KeyError) as error:
        print(f"cannot read a report: {error}")
        return 2

    if args.projects is None:
        projects = sorted(before, key=project_order)
    else:
        projects = sorted({name for name in args.projects.split(",") if name}, key=project_order)
        absent = [name for name in projects if name not in before]
        if absent:
            print(f"--projects names {', '.join(absent)}, which ran no test in the before report; there is nothing to compare")
            return 2
    if not projects:
        print("the before report has no tests")
        return 2
    if FULL_PROJECT not in projects:
        print(f"both reports must include {FULL_PROJECT}, which runs every test; without it every untagged test would look as if it stopped running")
        return 2
    # A project the after report lacks (or ran without a test) is the case the tags can break: say so, and still
    # compare it as empty, so the lists below show what it lost.
    emptied = [
        name for name in projects
        if any(ran(status) for status in before[name].values()) and not any(ran(status) for status in after.get(name, {}).values())
    ]
    for name in projects:
        after.setdefault(name, {})
    if FULL_PROJECT in emptied:
        print(f"the after report ran no test in {FULL_PROJECT}, which runs every test")
        return 2
    for side, name in ((before, "before"), (after, "after")):
        extra = sorted(set(side) - set(projects))
        if extra:
            print(f"note: {name} also has {', '.join(extra)}, which is not compared")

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

    print(f"\nRan tests before and none after (must be empty): {len(emptied)}")
    for name in emptied:
        where = "ran no test in the after report" if name in after_declared else "is not in the after report"
        print(f"- {name} ({where}; tests that ran there before: {sum(1 for s in before[name].values() if ran(s))})")
    if emptied:
        print("  If the after report ran fewer projects on purpose, name the projects to compare with --projects.")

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
        failed = [project for project in gone if before[project][key] in ("unexpected", "flaky")]
        note = f"; failed or was flaky there before: {', '.join(failed)}, so its result may depend on the width or the engine" if failed else ""
        print(f"- {show(key)} (left {', '.join(gone)}{note})")

    return 1 if stopped or emptied else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
