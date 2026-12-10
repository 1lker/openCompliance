#!/usr/bin/env python3
"""Area 1 offline pnpm-lock.yaml supply-chain & deprecation analyzer."""

import json
import re
import sys


def audit_lockfile(pkg_path, lock_path):
    with open(pkg_path, "r", encoding="utf-8") as fh:
        pkg = json.load(fh)
    with open(lock_path, "r", encoding="utf-8") as fh:
        lock_lines = fh.read().splitlines()

    unpinned = []
    for section in ("dependencies", "devDependencies"):
        for name, spec in sorted(pkg.get(section, {}).items()):
            if not re.match(r"^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$", str(spec)):
                unpinned.append({"section": section, "package": name, "specifier": spec})

    deprecated = []
    non_registry = []
    missing_integrity = []
    packages_count = 0
    in_packages = False
    current_pkg = None
    has_integrity = False

    for raw in lock_lines:
        if not raw or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            if in_packages and current_pkg and not has_integrity:
                missing_integrity.append(current_pkg)
            in_packages = raw.strip() == "packages:"
            current_pkg = None
            has_integrity = False
            continue
        if not in_packages:
            continue
        if raw.startswith("  ") and not raw.startswith("    ") and raw.rstrip().endswith(":"):
            if current_pkg and not has_integrity:
                missing_integrity.append(current_pkg)
            current_pkg = raw.strip().rstrip(":").strip("'\"")
            packages_count += 1
            has_integrity = False
            continue
        stripped = raw.strip()
        if "integrity:" in stripped:
            has_integrity = True
        if stripped.startswith("deprecated:"):
            deprecated.append({"package": current_pkg, "detail": stripped})
        if "tarball:" in stripped or stripped.startswith(("repo:", "type: git")):
            non_registry.append({"package": current_pkg, "detail": stripped})

    if in_packages and current_pkg and not has_integrity:
        missing_integrity.append(current_pkg)

    return {
        "method": "strictly_offline_lockfile_inspection",
        "online_pnpm_audit_executed": False,
        "direct_dependencies": len(pkg.get("dependencies", {})),
        "direct_dev_dependencies": len(pkg.get("devDependencies", {})),
        "lockfile_packages_count": packages_count,
        "unpinned_package_json_specifiers": unpinned,
        "deprecated_entries": deprecated,
        "non_registry_resolutions": non_registry,
        "missing_integrity_entries": missing_integrity,
    }


def main(argv=None):
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 3:
        raise SystemExit("Usage: web_lockfile_audit.py <package.json> <pnpm-lock.yaml> <out.json>")
    pkg_path, lock_path, out_path = args
    report = audit_lockfile(pkg_path, lock_path)
    with open(out_path, "w", encoding="utf-8") as fh:
        json.dump(report, fh, indent=2)


if __name__ == "__main__":
    main()
