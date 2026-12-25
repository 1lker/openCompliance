#!/usr/bin/env python3
"""Turns the crashes of a fuzz run into findings that only maintainers can read.

Usage: fuzz_report.py RUN_DIR SARIF_OUT

RUN_DIR holds artifacts/ (one file per crashing input, named <target>-<kind>-<hash>) and logs/
(<target>.log and <target>.exit, the exit code). Each finding carries the crashing input itself,
because the run's artifacts are public. Prints a Markdown summary without any of that, and exits 1
when a target crashed or stopped early. Stdlib only.
"""

import base64
import gzip
import os
import re
import sys

from findings import MEDIUM, public_summary, write_sarif

TOOL = "Parser fuzzing"
# An alert's text stays readable up to about this many characters.
INPUT_TEXT_MAX = 12_000
KINDS = {
    "crash": ("An input made a parser panic or read memory it must not", MEDIUM),
    "timeout": ("An input kept a parser busy for more than ten seconds", MEDIUM),
    "oom": ("An input made a parser use more than 2 GB", MEDIUM),
    "slow-unit": ("An input kept a parser busy for more than ten seconds", MEDIUM),
    "stopped": ("A fuzz target stopped early without naming an input", MEDIUM),
}
ARTIFACT = re.compile(r"^(?P<target>\w+)-(?P<kind>crash|timeout|oom|slow-unit)-[0-9a-f]+$")
# The lines of a log that say what went wrong and where.
TELLING = re.compile(r"panicked at .*(?:\n.*)?|^SUMMARY: .*|^==\d+==\s*ERROR: .*|^\s+#\d+ .* in open_compliance.*", re.M)


def read(path, mode="r"):
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "errors": "replace"})) as handle:
        return handle.read()


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    run, out = argv[1:]
    found, lines, crashed = [], [], set()

    def add(target, kind, detail):
        log = read(os.path.join(run, "logs", f"{target}.log"))
        why = "\n".join(TELLING.findall(log)[:12])
        found.append({
            "rule": kind, "subject": target, "line": 1,
            "file": f"scripts/security-scan/fuzz/fuzz_targets/{target}.rs",
            "detail": f"{detail}\n\n{why}",
        })

    for name in sorted(os.listdir(os.path.join(run, "artifacts"))):
        match = ARTIFACT.match(name)
        if not match:
            continue
        crashed.add(match["target"])
        packed = base64.b64encode(gzip.compress(read(os.path.join(run, "artifacts", name), "rb"))).decode()
        add(match["target"], match["kind"],
            f"input (gzip, base64): {packed}" if len(packed) <= INPUT_TEXT_MAX
            else f"the input is too long to show; fuzz {match['target']} locally with the saved corpus to find it again")

    for name in sorted(os.listdir(os.path.join(run, "logs"))):
        target, extension = os.path.splitext(name)
        if extension != ".log":
            continue
        code = read(os.path.join(run, "logs", f"{target}.exit")).strip()
        if code != "0" and target not in crashed:
            add(target, "stopped", f"exit code {code}")
        ran = re.search(r"^stat::number_of_executed_units:\s*(\d+)", read(os.path.join(run, "logs", name)), re.M)
        lines.append(f"- {target}: {ran[1] if ran else 'unknown number of'} inputs")

    count = write_sarif(out, TOOL, KINDS, found)
    print(public_summary("Parser fuzzing", count, TOOL, lines))
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
