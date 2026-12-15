#!/usr/bin/env python3
"""Writes the parser fuzz harness for a source checkout into a directory outside it.

    python3 scripts/security-scan/fuzz/prepare.py <source checkout> <harness directory>

The harness is its own Cargo workspace: Cargo.toml (from Cargo.toml.in, pointing at the
checkout's crates) and fuzz_targets/. Cargo.lock is left to the caller.

The parsers live in crates that link every connector. cargo-fuzz builds everything optimized, in
one codegen unit, with coverage instrumentation and AddressSanitizer, and so built, aws-sdk-ec2
alone needs about 29 GB. The fuzz targets never run connector code, so every AWS SDK crate in the
checkout's Cargo.lock is built unoptimized and without debug info. That alone is not enough,
because cargo-fuzz's RUSTFLAGS apply to every crate: build with `--codegen-units 16` too, which
brings aws-sdk-ec2 to about 10.6 GB (.github/workflows/fuzz.yml).
"""

import glob
import os
import re
import shutil
import sys

HERE = os.path.dirname(os.path.abspath(__file__))


def sdk_crates(lock_path: str) -> list[str]:
    with open(lock_path, encoding="utf-8") as fh:
        names = re.findall(r'^name = "(aws-sdk-[a-z0-9-]+)"$', fh.read(), flags=re.M)
    return sorted(set(names))


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    src, out = (os.path.abspath(arg) for arg in sys.argv[1:3])
    crates = sdk_crates(os.path.join(src, "Cargo.lock"))
    if not crates:
        sys.exit(f"no aws-sdk-* crates in {src}/Cargo.lock; check the memory note in {__file__}")

    with open(os.path.join(HERE, "Cargo.toml.in"), encoding="utf-8") as fh:
        manifest = fh.read()
    escaped = src.replace("\\", "\\\\").replace('"', '\\"')
    manifest = manifest.replace("@SRC_DIR@", escaped)
    manifest += "\n# Written by prepare.py: connector SDKs the fuzz targets link but never run.\n"
    for crate in crates:
        manifest += f'\n[profile.release.package."{crate}"]\nopt-level = 0\ndebug = false\n'

    targets = os.path.join(out, "fuzz_targets")
    os.makedirs(targets, exist_ok=True)
    for stale in glob.glob(os.path.join(targets, "*.rs")):
        os.remove(stale)
    for target in glob.glob(os.path.join(HERE, "fuzz_targets", "*.rs")):
        shutil.copy(target, targets)
    with open(os.path.join(out, "Cargo.toml"), "w", encoding="utf-8") as fh:
        fh.write(manifest)


if __name__ == "__main__":
    main()
