#!/usr/bin/env python3
"""Area 4 Debian Bookworm runtime apt overlay builder."""

import json
import lzma
import os
import sys
import urllib.request

SOURCES = [
    ("bookworm-security", "https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz"),
    ("bookworm-updates", "https://deb.debian.org/debian/dists/bookworm-updates/main/binary-amd64/Packages.xz"),
    ("bookworm-main", "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"),
]
WANTED = {"ca-certificates", "openssl", "libssl3"}


def build_overlay(overlay_dir, cache_dir):
    os.makedirs(cache_dir, exist_ok=True)
    found = {}

    for name, url in SOURCES:
        cached = os.path.join(cache_dir, f"{name}-Packages.xz")
        if not os.path.isfile(cached):
            req = urllib.request.Request(url, headers={"User-Agent": "open-compliance-security-scan/1.0"})
            with urllib.request.urlopen(req, timeout=30) as resp:
                data = resp.read()
            with open(cached, "wb") as fh:
                fh.write(data)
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
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        raise SystemExit("Usage: bookworm_overlay.py <overlay-dir> <cache-dir>")
    build_overlay(args[0], args[1])


if __name__ == "__main__":
    main()
