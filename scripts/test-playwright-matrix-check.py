#!/usr/bin/env python3
"""Self-check for scripts/playwright-matrix-check.py on small synthetic Playwright reports.

    python3 scripts/test-playwright-matrix-check.py

Each case writes a before and an after report in the shape of `playwright test --reporter=json`, runs the script
as `scripts/playwright-matrix-check.py BEFORE AFTER` would be run, and checks its exit status and what it prints.
No browser is started, and no workflow runs this file.
"""
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPT = Path(__file__).resolve().parent / "playwright-matrix-check.py"
ALL = ["chromium-360", "chromium-1440", "webkit-360"]


def report(tests, declared=ALL):
    """tests: {project: [(title, status), ...]}. Every test is in one spec file, a.spec.ts."""
    titles = sorted({title for rows in tests.values() for title, _ in rows})
    specs = []
    for title in titles:
        runs = [
            {"projectName": project, "status": dict(rows)[title]}
            for project, rows in tests.items()
            if title in dict(rows)
        ]
        specs.append({"title": title, "file": "a.spec.ts", "tests": runs})
    return {
        "config": {"projects": [{"name": name} for name in declared]},
        "suites": [{"title": "a.spec.ts", "file": "a.spec.ts", "specs": specs, "suites": []}],
    }


def every(projects, rows):
    return {project: list(rows) for project in projects}


class MatrixCheck(unittest.TestCase):
    def run_check(self, before, after, *options, declared_after=None):
        with tempfile.TemporaryDirectory() as folder:
            paths = []
            for name, tests, declared in (("before", before, ALL), ("after", after, declared_after or ALL)):
                path = Path(folder) / f"{name}.json"
                path.write_text(json.dumps(report(tests, declared)), encoding="utf8")
                paths.append(str(path))
            done = subprocess.run([sys.executable, "-I", str(SCRIPT), *options, *paths], capture_output=True, text=True)
        return done.returncode, done.stdout

    def test_a_test_that_leaves_a_narrow_project_is_listed_and_passes(self):
        before = every(ALL, [("kept", "expected"), ("narrowed", "expected")])
        after = {
            "chromium-360": [("kept", "expected")],
            "chromium-1440": [("kept", "expected"), ("narrowed", "expected")],
            "webkit-360": [("kept", "expected")],
        }
        code, out = self.run_check(before, after)
        self.assertEqual(code, 0, out)
        self.assertIn("Ran somewhere before and nowhere after (must be empty): 0", out)
        self.assertIn("no longer does: 1", out)
        self.assertIn("a.spec.ts › narrowed (left chromium-360, webkit-360)", out)

    def test_a_test_that_runs_nowhere_after_fails(self):
        before = every(ALL, [("kept", "expected"), ("lost", "expected")])
        after = every(ALL, [("kept", "expected"), ("lost", "skipped")])
        code, out = self.run_check(before, after)
        self.assertEqual(code, 1, out)
        self.assertIn("Ran somewhere before and nowhere after (must be empty): 1", out)

    def test_a_project_that_matched_no_test_after_fails(self):
        # What a typo in the config's grep leaves: the projects are in the config and have no suite.
        before = every(ALL, [("kept", "expected"), ("narrowed", "expected")])
        after = {"chromium-1440": [("kept", "expected"), ("narrowed", "expected")]}
        code, out = self.run_check(before, after)
        self.assertEqual(code, 1, out)
        self.assertIn("Ran tests before and none after (must be empty): 2", out)
        self.assertIn("- chromium-360 (ran no test in the after report; tests that ran there before: 2)", out)
        self.assertIn("- webkit-360 (ran no test in the after report; tests that ran there before: 2)", out)
        self.assertIn("--projects", out)

    def test_a_project_missing_from_the_after_report_fails(self):
        before = every(ALL, [("kept", "expected")])
        after = every(["chromium-1440", "chromium-360"], [("kept", "expected")])
        code, out = self.run_check(before, after, declared_after=["chromium-1440", "chromium-360"])
        self.assertEqual(code, 1, out)
        self.assertIn("- webkit-360 (is not in the after report; tests that ran there before: 1)", out)

    def test_naming_the_projects_to_compare_leaves_the_others_out(self):
        before = every(ALL, [("kept", "expected")])
        after = every(["chromium-1440", "chromium-360"], [("kept", "expected")])
        code, out = self.run_check(before, after, "--projects", "chromium-360,chromium-1440", declared_after=["chromium-1440", "chromium-360"])
        self.assertEqual(code, 0, out)
        self.assertIn("note: before also has webkit-360, which is not compared", out)
        self.assertNotIn("| webkit-360 |", out)

    def test_a_named_project_without_tests_after_still_fails(self):
        before = every(ALL, [("kept", "expected")])
        after = every(["chromium-1440", "chromium-360"], [("kept", "expected")])
        code, out = self.run_check(before, after, "--projects", ",".join(ALL), declared_after=["chromium-1440", "chromium-360"])
        self.assertEqual(code, 1, out)
        self.assertIn("- webkit-360", out)

    def test_a_named_project_that_ran_nothing_before_is_a_usage_error(self):
        before = every(["chromium-1440"], [("kept", "expected")])
        after = every(ALL, [("kept", "expected")])
        code, out = self.run_check(before, after, "--projects", "chromium-1440,webkit-360")
        self.assertEqual(code, 2, out)
        self.assertIn("webkit-360, which ran no test in the before report", out)

    def test_both_reports_need_the_project_that_runs_every_test(self):
        before = every(["chromium-360"], [("kept", "expected")])
        after = every(["chromium-360"], [("kept", "expected")])
        code, out = self.run_check(before, after)
        self.assertEqual(code, 2, out)
        self.assertIn("must include chromium-1440", out)

    def test_a_flaky_or_failed_test_that_leaves_a_project_is_flagged(self):
        before = {
            "chromium-360": [("flaky one", "flaky"), ("failing one", "unexpected"), ("steady one", "expected")],
            "chromium-1440": [("flaky one", "expected"), ("failing one", "expected"), ("steady one", "expected")],
            "webkit-360": [("flaky one", "expected"), ("failing one", "expected"), ("steady one", "expected")],
        }
        after = {
            "chromium-360": [("steady one", "expected")],
            "chromium-1440": [("flaky one", "expected"), ("failing one", "expected"), ("steady one", "expected")],
            "webkit-360": [("steady one", "expected")],
        }
        code, out = self.run_check(before, after)
        self.assertEqual(code, 0, out)
        flagged = [line for line in out.splitlines() if "failed or was flaky there before: chromium-360" in line]
        self.assertEqual(len(flagged), 2, out)
        self.assertTrue(any("flaky one" in line for line in flagged), out)
        self.assertTrue(any("failing one" in line for line in flagged), out)
        self.assertFalse(any("steady one" in line and "flaky there" in line for line in out.splitlines()), out)

    def test_the_documented_command_runs_without_python3_in_front(self):
        self.assertTrue(os.access(SCRIPT, os.X_OK), f"{SCRIPT} is not executable")
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "report.json"
            path.write_text(json.dumps(report(every(ALL, [("kept", "expected")]))), encoding="utf8")
            done = subprocess.run([str(SCRIPT), str(path), str(path)], capture_output=True, text=True)
        self.assertEqual(done.returncode, 0, done.stdout + done.stderr)


if __name__ == "__main__":
    unittest.main()
