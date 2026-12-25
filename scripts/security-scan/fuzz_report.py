#!/usr/bin/env python3
"""Turns the crashes of a fuzz run into findings that only maintainers can read.

Usage: fuzz_report.py RUN_DIR SARIF_OUT

RUN_DIR holds artifacts/ (one file per crashing input, named <target>-<kind>-<hash>) and logs/
(<target>.log and <target>.exit, the exit code). Each finding carries the crashing input itself,
because the run's artifacts are public. Exits 1 when a target crashed, stopped early or hardly ran.
The printed Markdown summary names no target and, on such a night, gives no number of inputs either:
a crash cuts that number short, which would point at the parser. Fuzzing is random, so a night
without a crash closes no alert: a person does, once the fix is in. Stdlib only.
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
# The slowest target reads thousands of inputs in half a minute; below this it did not really run.
LEAST_INPUTS = 100
TARGETS = os.path.join(os.path.dirname(os.path.abspath(__file__)), "fuzz", "fuzz_targets")
KINDS = {
    "crash": ("An input made a parser panic or read memory it must not", MEDIUM),
    "timeout": ("An input kept a parser busy for more than ten seconds", MEDIUM),
    "oom": ("An input made a parser use more than 2 GB", MEDIUM),
    "slow-unit": ("An input kept a parser busy for more than ten seconds", MEDIUM),
    "stopped": ("A fuzz target stopped early without naming an input, or hardly ran", MEDIUM),
}
ARTIFACT = re.compile(r"^(?P<target>\w+)-(?P<kind>crash|timeout|oom|slow-unit)-[0-9a-f]+$")
# The lines of a log that say what went wrong and where.
TELLING = re.compile(r"panicked at .*(?:\n.*)?|^SUMMARY: .*|^==\d+==\s*ERROR: .*|^\s+#\d+ .* in open_compliance.*", re.M)


# Where a fault is: the line that panicked, else the first function of ours on the stack.
PLACES = (re.compile(r"panicked at (\S+?:\d+)"), re.compile(r"^\s+#\d+ \S+ in (open_compliance\S*)", re.M))


def listed(directory):
    return sorted(os.listdir(directory)) if os.path.isdir(directory) else []


def read(path, mode="r"):
    if not os.path.exists(path):
        return b"" if "b" in mode else ""
    with open(path, mode, **({} if "b" in mode else {"encoding": "utf-8", "errors": "replace"})) as handle:
        return handle.read()


def main(argv):
    if len(argv) != 3:
        raise SystemExit(__doc__)
    run, out = argv[1:]
    found, inputs, crashed = [], 0, set()

    def add(target, kind, detail, place=None):
        log = read(os.path.join(run, "logs", f"{target}.log"))
        why = "\n".join(TELLING.findall(log)[:12])
        seen = next((match[1] for pattern in PLACES if (match := pattern.search(log))), None)
        found.append({
            "rule": kind, "subject": target, "place": place and (seen or place), "line": 1,
            "file": f"scripts/security-scan/fuzz/fuzz_targets/{target}.rs",
            "detail": f"{detail}\n\n{why}",
        })

    for name in listed(os.path.join(run, "artifacts")):
        match = ARTIFACT.match(name)
        if not match:
            continue
        crashed.add(match["target"])
        packed = base64.b64encode(gzip.compress(read(os.path.join(run, "artifacts", name), "rb"))).decode()
        add(match["target"], match["kind"],
            f"input (gzip, base64): {packed}" if len(packed) <= INPUT_TEXT_MAX
            else f"the input is too long to show; fuzz {match['target']} locally with the saved corpus to find it again",
            name)

    targets = [name[:-3] for name in listed(TARGETS)
               if name.endswith(".rs") and "fuzz_target!" in read(os.path.join(TARGETS, name))]
    if not targets:
        raise SystemExit("No fuzz targets found.")
    for target in targets:
        code = read(os.path.join(run, "logs", f"{target}.exit")).strip()
        ran = re.search(r"^stat::number_of_executed_units:\s*(\d+)", read(os.path.join(run, "logs", f"{target}.log")), re.M)
        count = int(ran[1]) if ran else 0
        inputs += count
        if target not in crashed and (code != "0" or count < LEAST_INPUTS):
            add(target, "stopped", f"exit code {code or 'missing'} after {count} inputs")

    count = write_sarif(out, TOOL, "parser-fuzzing", KINDS, found)
    lines = [f"- {len(targets)} fuzz targets"] + ([] if count else [f"- {inputs} inputs in all"])
    print(public_summary("Parser fuzzing", count, TOOL, lines))
    return 1 if count else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
