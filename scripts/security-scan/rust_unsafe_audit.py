#!/usr/bin/env python3
"""Area 2 exhaustive Rust unsafe keyword analyzer."""

import json
import os
import re
import sys

UNSAFE_RE = re.compile(r"\bunsafe\b")
HEX_DIGITS = frozenset("0123456789abcdefABCDEF")
SIMPLE_CHAR_ESCAPES = frozenset(("'", '"', "\\", "n", "r", "t", "0"))


def _is_ident_char(ch):
    return ch.isalnum() or ch == "_"


def _match_char_or_byte_literal(src, i):
    """Return end index (exclusive) if src[i:] starts a Rust char ('...') or byte (b'...') literal."""
    n = len(src)
    if src[i] == "b":
        if i > 0 and _is_ident_char(src[i - 1]):
            return None
        if i + 1 >= n or src[i + 1] != "'":
            return None
        is_byte = True
        j = i + 2
    elif src[i] == "'":
        is_byte = False
        j = i + 1
    else:
        return None

    if j >= n:
        return None

    if src[j] == "\\":
        if j + 1 >= n:
            return None
        esc = src[j + 1]
        if esc in SIMPLE_CHAR_ESCAPES:
            if j + 2 < n and src[j + 2] == "'":
                return j + 3
            return None
        if esc == "x":
            if (
                j + 4 < n
                and src[j + 2] in HEX_DIGITS
                and src[j + 3] in HEX_DIGITS
                and src[j + 4] == "'"
            ):
                return j + 5
            return None
        if esc == "u" and not is_byte and j + 2 < n and src[j + 2] == "{":
            k = j + 3
            digits = 0
            while k < n and (src[k] in HEX_DIGITS or src[k] == "_"):
                if src[k] in HEX_DIGITS:
                    digits += 1
                k += 1
            if digits >= 1 and k < n and src[k] == "}" and k + 1 < n and src[k + 1] == "'":
                return k + 2
            return None
        return None

    if src[j] in ("'", "\\", "\n", "\r"):
        return None
    if is_byte and ord(src[j]) >= 128:
        return None
    if j + 1 < n and src[j + 1] == "'":
        return j + 2
    return None


def _match_raw_string_start(src, i):
    """Return (content_start, hashes) if src[i:] begins r/br/cr raw string literal."""
    n = len(src)
    if i > 0 and _is_ident_char(src[i - 1]):
        return None
    if src[i] == "r":
        j = i + 1
    elif src[i] in ("b", "c") and i + 1 < n and src[i + 1] == "r":
        j = i + 2
    else:
        return None
    hashes = 0
    while j < n and src[j] == "#":
        hashes += 1
        j += 1
    if j < n and src[j] == '"':
        return j + 1, hashes
    return None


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
        char_end = _match_char_or_byte_literal(src, i)
        if char_end is not None:
            out.extend(" " * (char_end - i))
            i = char_end
            continue
        raw_start = _match_raw_string_start(src, i)
        if raw_start is not None:
            content_start, hashes = raw_start
            out.extend(" " * (content_start - i))
            i = content_start
            end_seq = '"' + ("#" * hashes)
            while i < n:
                if src.startswith(end_seq, i):
                    out.extend(" " * len(end_seq))
                    i += len(end_seq)
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        if ch in ("b", "c") and nxt == '"' and (i == 0 or not _is_ident_char(src[i - 1])):
            out.extend("  ")
            i += 2
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
                    i += 2
                    continue
                if src[i] == '"':
                    out.append(" ")
                    i += 1
                    break
                out.append("\n" if src[i] == "\n" else " ")
                i += 1
            continue
        if ch == '"':
            out.append(" ")
            i += 1
            while i < n:
                if src[i] == "\\" and i + 1 < n:
                    out.append(" ")
                    out.append("\n" if src[i + 1] == "\n" else " ")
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
