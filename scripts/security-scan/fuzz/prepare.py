#!/usr/bin/env python3
"""Writes the parser fuzz harness for a source checkout into a directory outside it.

    python3 scripts/security-scan/fuzz/prepare.py <source checkout> <harness directory>

The harness is its own Cargo workspace: Cargo.toml (from Cargo.toml.in, pointing at the
checkout's crates), fuzz_targets/ and, in corpus/, the example inputs in seeds/. Inputs already in
corpus/ stay. Cargo.lock is left to the caller.
"""

import glob
import os
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, out = (os.path.abspath(arg) for arg in sys.argv[1:3])
    with open(os.path.join(HERE, "Cargo.toml.in"), encoding="utf-8") as fh:
        manifest = fh.read()
    escaped = src.replace("\\", "\\\\").replace('"', '\\"')
    manifest = manifest.replace("@SRC_DIR@", escaped)
    targets = os.path.join(out, "fuzz_targets")
    os.makedirs(targets, exist_ok=True)
    for stale in glob.glob(os.path.join(targets, "*.rs")):
        os.remove(stale)
    for target in glob.glob(os.path.join(HERE, "fuzz_targets", "*.rs")):
        shutil.copy(target, targets)
    shutil.copytree(os.path.join(HERE, "seeds"), os.path.join(out, "corpus"), dirs_exist_ok=True)
    with open(os.path.join(out, "Cargo.toml"), "w", encoding="utf-8") as fh:
        fh.write(manifest)


if __name__ == "__main__":
    main()
