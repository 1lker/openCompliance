#!/usr/bin/env python3
"""Area 2 exhaustive Rust unsafe keyword analyzer."""

import json
import os
import re
import sys

UNSAFE_RE = re.compile(r"\bunsafe\b")


def strip_rust_comments_and_strings(src):
    out = []
    i = 0
    n = len(src)
    while i < n:
        ch = src[i]
        nxt = src[i + 1] if i + 1 < n else ""
        if ch == "/" and nxt == "/":
            while i < n and src[i] != "\n":
                out.append(" ")
                i += 1
            continue
        if ch == "/" and nxt == "*":
            depth = 1
            out.extend("  ")
            i += 2
            while i < n and depth > 0:
                if src[i] == "/" and i + 1 < n and src[i + 1] == "*":
                    depth += 1
                    out.extend("  ")
                    i += 2
                elif src[i] == "*" and i + 1 < n and src[i + 1] == "/":
                    depth -= 1
                    out.extend("  ")
                    i += 2
                else:
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
            continue
        if ch == "r" and i + 1 < n and src[i + 1] in ("#", '"'):
            j = i + 1
            hashes = 0
            while j < n and src[j] == "#":
                hashes += 1
                j += 1
            if j < n and src[j] == '"':
                out.extend(" " * (j - i + 1))
                i = j + 1
                end_seq = '"' + ("#" * hashes)
                while i < n:
                    if src.startswith(end_seq, i):
                        out.extend(" " * len(end_seq))
                        i += len(end_seq)
                        break
                    out.append("\n" if src[i] == "\n" else " ")
                    i += 1
                continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.extend("  ")
                    i += 2
                    continue
                if src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        out.append(ch)
        i += 1
    return "".join(out)


def find_unsafe_in_source(raw, rel_path=""):
    raw_lines = raw.splitlines()
    cleaned = strip_rust_comments_and_strings(raw)
    hits = []
    for lineno, line in enumerate(cleaned.splitlines(), 1):
        if UNSAFE_RE.search(line):
            hits.append({
                "file": rel_path,
                "line": lineno,
                "source": raw_lines[lineno - 1].strip(),
            })
    return hits


def scan_directory(root):
    files_scanned = 0
    hits = []
    for dirpath, _, filenames in os.walk(root):
        for fn in sorted(filenames):
            if not fn.endswith(".rs"):
                continue
            files_scanned += 1
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, root)
            with open(full, "r", encoding="utf-8", errors="replace") as fh:
                raw = fh.read()
            hits.extend(find_unsafe_in_source(raw, f"apps/api/{rel}"))
    return {
        "rs_files_scanned": files_scanned,
        "unsafe_count": len(hits),
        "occurrences": hits,
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit("Usage: rust_unsafe_audit.py <apps-api-dir> <out.json>")
    root, out_path = args
    report = scan_directory(root)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)


if __name__ == "__main__":
    main()
