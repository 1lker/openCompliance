#!/usr/bin/env python3
"""Area 4 Debian Bookworm runtime apt overlay builder.

Synthesizes the post-`apt-get upgrade` + `apt-get install --no-install-recommends ca-certificates`
`/var/lib/dpkg/status` rootfs for `trivy rootfs` so Docker-less Area 4 scans report the same OS
package CVEs as scanning the built runtime container image.
"""

import argparse
import json
import lzma
import os
import re
import sys
import time
import urllib.request

SOURCES = [
    ("bookworm-security", "https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz"),
    ("bookworm-updates", "https://deb.debian.org/debian/dists/bookworm-updates/main/binary-amd64/Packages.xz"),
    ("bookworm-main", "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"),
]
ADDED_ROOT_PACKAGES = ("ca-certificates",)
STANDALONE_FALLBACK_PACKAGES = {"ca-certificates", "openssl", "libssl3"}
DEFAULT_MAX_AGE_DAYS = 7

_STATUS_FIELDS = (
    "Package:",
    "Version:",
    "Architecture:",
    "Source:",
    "Maintainer:",
    "Section:",
    "Priority:",
)
_DEP_NAME_RE = re.compile(r"^\s*([a-z0-9][a-z0-9+.-]*)(?::[a-z0-9-]+)?")


def _deb_char_order(ch):
    """Character ordering for non-digit runs per deb-version(7)."""
    if ch == "~":
        return -1
    if ch == "":
        return 0
    if ch.isalpha():
        return ord(ch)
    return ord(ch) + 256


def _compare_deb_part(a, b):
    """Compare Debian upstream_version or debian_revision strings per deb-version(7)."""
    ia = 0
    ib = 0
    na = len(a)
    nb = len(b)
    while ia < na or ib < nb:
        # 1. Compare leading non-digit segments character by character.
        ja = ia
        while ja < na and not a[ja].isdigit():
            ja += 1
        jb = ib
        while jb < nb and not b[jb].isdigit():
            jb += 1
        sa = a[ia:ja]
        sb = b[ib:jb]
        for k in range(max(len(sa), len(sb))):
            ca = sa[k] if k < len(sa) else ""
            cb = sb[k] if k < len(sb) else ""
            oa = _deb_char_order(ca)
            ob = _deb_char_order(cb)
            if oa != ob:
                return -1 if oa < ob else 1
        ia = ja
        ib = jb

        # 2. Compare leading digit segments numerically (empty counts as 0).
        ja = ia
        while ja < na and a[ja].isdigit():
            ja += 1
        jb = ib
        while jb < nb and b[jb].isdigit():
            jb += 1
        va = int(a[ia:ja]) if ja > ia else 0
        vb = int(b[ib:jb]) if jb > ib else 0
        if va != vb:
            return -1 if va < vb else 1
        ia = ja
        ib = jb
    return 0


def compare_deb_versions(a, b):
    """Compare two Debian package versions per deb-version(7); returns -1, 0, or 1."""
    if a == b:
        return 0

    def split_ver(v):
        if ":" in v:
            ep_str, rest = v.split(":", 1)
            epoch = int(ep_str)
        else:
            epoch, rest = 0, v
        if "-" in rest:
            upstream, revision = rest.rsplit("-", 1)
        else:
            upstream, revision = rest, "0"
        return epoch, upstream, revision

    ea, ua, ra = split_ver(a)
    eb, ub, rb = split_ver(b)
    if ea != eb:
        return -1 if ea < eb else 1
    cmp_u = _compare_deb_part(ua, ub)
    if cmp_u != 0:
        return cmp_u
    return _compare_deb_part(ra, rb)


def _download_atomic(url, dest_path):
    req = urllib.request.Request(url, headers={"User-Agent": "open-compliance-security-scan/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
    tmp_path = f"{dest_path}.tmp.{os.getpid()}"
    with open(tmp_path, "wb") as fh:
        fh.write(data)
    os.replace(tmp_path, dest_path)


def _parse_stanza_fields(stanza):
    """Parse unfolded RFC-822-style Debian Packages stanza fields."""
    fields = {}
    current_key = None
    for line in stanza.splitlines():
        if not line:
            continue
        if line[0] in (" ", "\t"):
            if current_key is not None:
                fields[current_key] = fields[current_key] + " " + line.strip()
        elif ":" in line:
            key, val = line.split(":", 1)
            current_key = key.strip()
            fields[current_key] = val.strip()
    return fields


def _format_status_stanza(stanza):
    lines = [line for line in stanza.splitlines() if line.startswith(_STATUS_FIELDS)]
    lines.append("Status: install ok installed")
    return "\n".join(lines)


def _format_trivy_pkg_version(pkg):
    ver = (pkg.get("Version") or "").strip()
    release = (pkg.get("Release") or "").strip()
    epoch = pkg.get("Epoch")
    if release:
        ver = f"{ver}-{release}"
    if epoch:
        ver = f"{epoch}:{ver}"
    return ver


def _format_trivy_pkg_stanza(pkg):
    name = pkg["Name"]
    ver = _format_trivy_pkg_version(pkg)
    lines = [f"Package: {name}", f"Version: {ver}"]
    arch = (pkg.get("Arch") or "").strip()
    if arch:
        lines.append(f"Architecture: {arch}")
    src_name = (pkg.get("SrcName") or "").strip()
    if src_name and src_name != name:
        src_ver = (pkg.get("SrcVersion") or "").strip()
        src_rel = (pkg.get("SrcRelease") or "").strip()
        src_ep = pkg.get("SrcEpoch")
        if src_ver:
            if src_rel:
                src_ver = f"{src_ver}-{src_rel}"
            if src_ep:
                src_ver = f"{src_ep}:{src_ver}"
        if src_ver and src_ver != ver:
            lines.append(f"Source: {src_name} ({src_ver})")
        else:
            lines.append(f"Source: {src_name}")
    maintainer = (pkg.get("Maintainer") or "").strip()
    if maintainer:
        lines.append(f"Maintainer: {maintainer}")
    lines.append("Status: install ok installed")
    return "\n".join(lines)


def _parse_dep_groups(raw):
    """Parse a Debian Depends/Pre-Depends field into list of alternative package-name lists."""
    groups = []
    if not raw:
        return groups
    for group in raw.split(","):
        alts = []
        for alt in group.split("|"):
            m = _DEP_NAME_RE.match(alt)
            if m:
                alts.append(m.group(1))
        if alts:
            groups.append(alts)
    return groups


def _parse_provides(raw):
    names = set()
    if not raw:
        return names
    for item in raw.split(","):
        m = _DEP_NAME_RE.match(item)
        if m:
            names.add(m.group(1))
    return names


def load_debian_index(cache_dir, refresh=False, max_age_days=DEFAULT_MAX_AGE_DAYS):
    """Load the highest-version stanza for every package across Bookworm security/updates/main."""
    os.makedirs(cache_dir, exist_ok=True)
    index = {}
    now = time.time()

    for name, url in SOURCES:
        cached = os.path.join(cache_dir, f"{name}-Packages.xz")
        if refresh or not os.path.isfile(cached):
            _download_atomic(url, cached)
        elif max_age_days is not None and max_age_days >= 0:
            age_days = (now - os.path.getmtime(cached)) / 86400.0
            if age_days > max_age_days:
                print(
                    f"WARN: cached Debian index {cached} is {age_days:.1f} days old "
                    f"(refresh via bookworm_overlay.py --refresh or pass --refresh-debian-cache before release scans)",
                    file=sys.stderr,
                )
        with lzma.open(cached, "rt", encoding="utf-8", errors="replace") as fh:
            text = fh.read()
        for stanza in text.split("\n\n"):
            if not stanza.strip():
                continue
            fields = _parse_stanza_fields(stanza)
            pkg = fields.get("Package")
            ver = fields.get("Version")
            if not pkg or not ver:
                continue
            existing = index.get(pkg)
            if existing is None or compare_deb_versions(ver, existing["version"]) > 0:
                index[pkg] = {
                    "version": ver,
                    "status": _format_status_stanza(stanza),
                    "depends": _parse_dep_groups(fields.get("Pre-Depends", ""))
                    + _parse_dep_groups(fields.get("Depends", "")),
                    "provides": _parse_provides(fields.get("Provides", "")),
                }
    return index


def _load_base_report(base_report_path):
    """Extract (debian_version, {pkg_name: trivy_pkg_dict}) from Trivy base image JSON."""
    if not base_report_path or not os.path.isfile(base_report_path):
        return None, None
    with open(base_report_path, "r", encoding="utf-8") as fh:
        doc = json.load(fh)
    os_name = ((doc.get("Metadata") or {}).get("OS") or {}).get("Name", "").strip()
    debian_ver = os_name if (os_name and os_name[0].isdigit()) else "12.15"
    base_pkgs = {}
    for result in doc.get("Results") or []:
        for pkg in result.get("Packages") or []:
            name = (pkg.get("Name") or "").strip()
            if name and (pkg.get("AnalyzedBy") in (None, "", "dpkg") or result.get("Class") == "os-pkgs"):
                base_pkgs[name] = pkg
    return debian_ver, base_pkgs


def _resolve_installed_set(index, base_pkgs, root_packages):
    """Simulate `apt-get upgrade --no-install-recommends && apt-get install --no-install-recommends <roots>`."""
    installed = {}
    provided = set()

    def record_from_index(pkg_name):
        entry = index[pkg_name]
        installed[pkg_name] = entry["status"]
        provided.add(pkg_name)
        provided.update(entry["provides"])

    # 1. Upgrade every installed base package when the Bookworm index has a newer version.
    for pkg_name, trivy_pkg in sorted(base_pkgs.items()):
        base_ver = _format_trivy_pkg_version(trivy_pkg)
        candidate = index.get(pkg_name)
        if candidate is not None and (not base_ver or compare_deb_versions(candidate["version"], base_ver) >= 0):
            record_from_index(pkg_name)
        else:
            installed[pkg_name] = _format_trivy_pkg_stanza(trivy_pkg)
            provided.add(pkg_name)

    # 2. Install root_packages and their unsatisfied transitive Depends/Pre-Depends.
    queue = list(root_packages)
    while queue:
        pkg_name = queue.pop(0)
        if pkg_name in installed:
            continue
        if pkg_name not in index:
            raise RuntimeError(f"required package {pkg_name!r} not found in Debian Bookworm indexes")
        record_from_index(pkg_name)
        for alts in index[pkg_name]["depends"]:
            if any(alt in installed or alt in provided for alt in alts):
                continue
            chosen = next((alt for alt in alts if alt in index), None)
            if chosen is not None:
                queue.append(chosen)

    return installed


def build_overlay(
    overlay_dir,
    cache_dir,
    refresh=False,
    max_age_days=DEFAULT_MAX_AGE_DAYS,
    base_report=None,
    added_packages=ADDED_ROOT_PACKAGES,
):
    index = load_debian_index(cache_dir, refresh=refresh, max_age_days=max_age_days)

    if base_report is None:
        candidate_report = os.path.join(os.path.dirname(overlay_dir), "trivy-image-debian_bookworm-slim.json")
        if os.path.isfile(candidate_report):
            base_report = candidate_report

    debian_ver, base_pkgs = _load_base_report(base_report)
    if base_pkgs:
        selected = _resolve_installed_set(index, base_pkgs, added_packages)
    else:
        debian_ver = debian_ver or "12.15"
        missing = sorted(pkg for pkg in STANDALONE_FALLBACK_PACKAGES if pkg not in index)
        if missing:
            raise RuntimeError(f"resolved only {sorted(STANDALONE_FALLBACK_PACKAGES - set(missing))} of {sorted(STANDALONE_FALLBACK_PACKAGES)}")
        selected = {pkg: index[pkg]["status"] for pkg in sorted(STANDALONE_FALLBACK_PACKAGES)}
        print(
            "WARN: no Trivy base image report supplied; synthesized added packages only "
            "(pass --base-report trivy-image-debian_bookworm-slim.json for full upgraded runtime rootfs)",
            file=sys.stderr,
        )

    os.makedirs(os.path.join(overlay_dir, "etc"), exist_ok=True)
    os.makedirs(os.path.join(overlay_dir, "var", "lib", "dpkg"), exist_ok=True)
    with open(os.path.join(overlay_dir, "etc", "debian_version"), "w", encoding="utf-8") as fh:
        fh.write(f"{debian_ver}\n")
    with open(os.path.join(overlay_dir, "etc", "os-release"), "w", encoding="utf-8") as fh:
        fh.write('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
    with open(os.path.join(overlay_dir, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as fh:
        fh.write("\n\n".join(selected[k] for k in sorted(selected)) + "\n")
    return len(selected)


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build Debian Bookworm runtime apt overlay for Trivy rootfs.")
    parser.add_argument("overlay_dir")
    parser.add_argument("cache_dir")
    parser.add_argument("--refresh", action="store_true", help="Re-download Debian Bookworm Packages.xz indexes")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    parser.add_argument(
        "--base-report",
        default=None,
        help="Path to Trivy JSON report for debian:bookworm-slim (--list-all-pkgs) to simulate apt-get upgrade",
    )
    args = parser.parse_args(argv)
    build_overlay(
        args.overlay_dir,
        args.cache_dir,
        refresh=args.refresh,
        max_age_days=args.max_age_days,
        base_report=args.base_report,
    )


if __name__ == "__main__":
    main()
