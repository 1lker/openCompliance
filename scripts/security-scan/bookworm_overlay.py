#!/usr/bin/env python3
"""Area 4 Debian Bookworm runtime apt overlay builder."""

import argparse
import json
import lzma
import os
import sys
import time
import urllib.request

SOURCES = [
    ("bookworm-security", "https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz"),
    ("bookworm-updates", "https://deb.debian.org/debian/dists/bookworm-updates/main/binary-amd64/Packages.xz"),
    ("bookworm-main", "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"),
]
WANTED = {"ca-certificates", "openssl", "libssl3"}
DEFAULT_MAX_AGE_DAYS = 7


def _download_atomic(url, dest_path):
    req = urllib.request.Request(url, headers={"User-Agent": "open-compliance-security-scan/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        data = resp.read()
    tmp_path = f"{dest_path}.tmp.{os.getpid()}"
    with open(tmp_path, "wb") as fh:
        fh.write(data)
    os.replace(tmp_path, dest_path)


def build_overlay(overlay_dir, cache_dir, refresh=False, max_age_days=DEFAULT_MAX_AGE_DAYS):
    os.makedirs(cache_dir, exist_ok=True)
    found = {}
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
            pkg = None
            for line in stanza.splitlines():
                if line.startswith("Package: "):
                    pkg = line.split(": ", 1)[1].strip()
                    break
            if pkg in WANTED and pkg not in found:
                lines = [
                    line
                    for line in stanza.splitlines()
                    if line.startswith(("Package:", "Version:", "Architecture:", "Source:", "Maintainer:", "Section:", "Priority:"))
                ]
                lines.append("Status: install ok installed")
                found[pkg] = "\n".join(lines)

    if len(found) == len(WANTED):
        debian_ver = "12.15"
        base_report = os.path.join(os.path.dirname(overlay_dir), "trivy-image-debian_bookworm-slim.json")
        if os.path.isfile(base_report):
            try:
                with open(base_report, "r", encoding="utf-8") as fh:
                    os_name = ((json.load(fh).get("Metadata") or {}).get("OS") or {}).get("Name", "").strip()
                    if os_name and os_name[0].isdigit():
                        debian_ver = os_name
            except Exception:
                pass
        os.makedirs(os.path.join(overlay_dir, "etc"), exist_ok=True)
        os.makedirs(os.path.join(overlay_dir, "var", "lib", "dpkg"), exist_ok=True)
        with open(os.path.join(overlay_dir, "etc", "debian_version"), "w", encoding="utf-8") as fh:
            fh.write(f"{debian_ver}\n")
        with open(os.path.join(overlay_dir, "etc", "os-release"), "w", encoding="utf-8") as fh:
            fh.write('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
        with open(os.path.join(overlay_dir, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as fh:
            fh.write("\n\n".join(found[k] for k in sorted(found)) + "\n")
    else:
        raise RuntimeError(f"resolved only {sorted(found)} of {sorted(WANTED)}")


def main(argv=None):
    parser = argparse.ArgumentParser(description="Build Debian Bookworm runtime apt overlay for Trivy rootfs.")
    parser.add_argument("overlay_dir")
    parser.add_argument("cache_dir")
    parser.add_argument("--refresh", action="store_true", help="Re-download Debian Bookworm Packages.xz indexes")
    parser.add_argument("--max-age-days", type=float, default=DEFAULT_MAX_AGE_DAYS)
    args = parser.parse_args(argv)
    build_overlay(args.overlay_dir, args.cache_dir, refresh=args.refresh, max_age_days=args.max_age_days)


if __name__ == "__main__":
    main()
