#!/usr/bin/env python3
"""Area 1 offline pnpm-lock.yaml supply-chain & deprecation analyzer."""

import json
import re
import sys

INLINE_INTEGRITY_RE = re.compile(r"(?:^|[{,\s])integrity\s*:")
INLINE_NON_REGISTRY_RE = re.compile(
    r"(?:^|[{,\s])(?:tarball\s*:|repo\s*:|commit\s*:|directory\s*:|type\s*:\s*['\"]?(?:git|directory)['\"]?(?:\s*[,}]|$))"
)
MULTILINE_TYPE_NON_REGISTRY_RE = re.compile(r"^type\s*:\s*['\"]?(?:git|directory)['\"]?\s*$")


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
    in_resolution = False
    current_pkg = None
    has_integrity = False
    current_non_registry_details = []

    def finish_package():
        nonlocal current_pkg, has_integrity, in_resolution, current_non_registry_details
        if current_pkg is not None:
            if not has_integrity:
                missing_integrity.append(current_pkg)
            if current_non_registry_details:
                non_registry.append({
                    "package": current_pkg,
                    "detail": "; ".join(current_non_registry_details),
                })
        current_pkg = None
        has_integrity = False
        in_resolution = False
        current_non_registry_details = []

    for raw in lock_lines:
        if not raw or raw.lstrip().startswith("#"):
            continue
        if not raw.startswith(" "):
            if in_packages:
                finish_package()
            in_packages = raw.strip() == "packages:"
            continue
        if not in_packages:
            continue
        if raw.startswith("  ") and not raw.startswith("    ") and raw.rstrip().endswith(":"):
            finish_package()
            current_pkg = raw.strip().rstrip(":").strip("'\"")
            packages_count += 1
            continue
        if current_pkg is None:
            continue

        stripped = raw.strip()
        if raw.startswith("    ") and not raw.startswith("      "):
            if stripped.startswith("resolution:"):
                res_val = stripped[len("resolution:"):].strip()
                if res_val:
                    in_resolution = False
                    if INLINE_INTEGRITY_RE.search(res_val):
                        has_integrity = True
                    if INLINE_NON_REGISTRY_RE.search(res_val):
                        current_non_registry_details.append(stripped)
                else:
                    in_resolution = True
                continue
            in_resolution = False
            if stripped.startswith("integrity:"):
                has_integrity = True
            if stripped.startswith("deprecated:"):
                deprecated.append({"package": current_pkg, "detail": stripped})
            if (
                stripped.startswith(("tarball:", "repo:", "commit:", "directory:"))
                or MULTILINE_TYPE_NON_REGISTRY_RE.match(stripped)
            ):
                current_non_registry_details.append(stripped)
            continue

        if in_resolution and raw.startswith("      "):
            if stripped.startswith("integrity:"):
                has_integrity = True
            if (
                stripped.startswith(("tarball:", "repo:", "commit:", "directory:"))
                or MULTILINE_TYPE_NON_REGISTRY_RE.match(stripped)
            ):
                current_non_registry_details.append(stripped)

    if in_packages:
        finish_package()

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
