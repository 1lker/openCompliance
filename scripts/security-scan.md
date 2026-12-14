# Security Scan Runbook

`scripts/security-scan.sh` runs all six Open Compliance security scan areas locally on a Linux build host with zero telemetry, zero cloud uploads, and zero modifications to system packages or the repository tree.

Supporting analyzers, dynamic scan suites, fuzz harness templates, and stdlib unit tests live beside the runner under `scripts/security-scan/`.

## Scan Areas and Tested Tool Versions

All binaries, virtualenvs, rule repositories, vulnerability databases, and caches live under a single user-level directory (`--tools-dir`, default `$HOME/work/security-scan`).

| Area | Scope | Tools and Tested Versions |
|---|---|---|
| **1 — Dependencies** | `Cargo.lock` and `apps/web/pnpm-lock.yaml` CVEs, unmaintained/yanked crates, licenses, sources, lockfile hygiene | `cargo-audit` `0.23.0` (RustSec `advisory-db`), `cargo-deny` `0.22.3`, `osv-scanner` `2.7.1` (`osv-scalibr` `0.5.3`), `trivy` `0.77.0`, `scripts/security-scan/web_lockfile_audit.py` (Python `3.12.3`) |
| **2 — Static Analysis** | Offline SAST, Rust strict/pedantic Clippy (`--lib --bins` and `--all-targets`), exhaustive `unsafe` audit, strict `tsc` overlay, TypeScript AST sink audit | `semgrep` `1.189.0` (local open-source `semgrep-rules`), `cargo-clippy` `0.1.95` (`rustc` `1.95.0`), `scripts/security-scan/rust_unsafe_audit.py`, `tsc` `5.9.3`, `eslint` `10.16.0`, `scripts/security-scan/ts_ast_audit.mjs`, `node` `v24.23.0`, `pnpm` `11.25.0` |
| **3 — Secrets** | Working tree and full git history across all branches | `gitleaks` `8.30.1`, `trufflehog` `3.100.1` |
| **4 — Containers & Deployment IaC** | Digest-pinned OCI images, Debian Bookworm runtime apt overlay, Dockerfile, Compose overlays, CloudFormation, deployment scripts | `trivy` `0.77.0` (`image --image-src remote`, `rootfs`, `config`), `scripts/security-scan/bookworm_overlay.py`, `hadolint` `2.16.1`, `checkov` `3.4.14`, `shellcheck` `0.12.0` |
| **5 — Dynamic Scan** | Live loopback `http://` instance auth/session, OpenAPI RBAC across all roles, optional cross-workspace isolation, upload/download hardening, security headers, CSRF, CORS, passive OpenAPI + spider scan | `scripts/security-scan/dynamic_check.py`, `scripts/security-scan/zap_scan.py`, OWASP ZAP `2.17.1` (bundled `openapi-beta-58.zap`) on Adoptium Temurin JRE `21.0.13.1+2` |
| **6 — Parser Fuzzing** | Memory safety, panic resilience, and algorithmic bounds on untrusted file parsers | `cargo-fuzz` `0.13.2` (`libfuzzer-sys` `0.4`) on isolated `rustc` `1.102.0-nightly` (`nightly-2026-12-09`) + AddressSanitizer |

Supporting bootstrap tool: `uv` `0.13.13` (creates isolated Python virtualenvs for `semgrep` and `checkov` without system `pip` or `apt-get`).

## Offline, Privacy, and Host-Isolation Guarantees

- **Nothing leaves the host.** Source files, dependency graphs, candidate secrets, and findings are never uploaded.
  - `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`, `--metrics=off --disable-version-check` against local `semgrep-rules` (never `--config auto`).
  - `TRIVY_DISABLE_TELEMETRY=true`, `--skip-db-update --skip-version-check` (and `--skip-check-update` on `config`).
  - `cargo-audit --no-fetch`, `cargo-deny --offline`, `osv-scanner --offline`.
  - `trufflehog --no-verification --no-update` (candidate credentials are never sent to third-party verification endpoints).
  - `unset BC_API_KEY PRISMA_API_URL`, `BC_SKIP_MAPPING=TRUE`, `CHECKOV_RUN_SCA_PACKAGE_SCAN_V2=FALSE`, `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`, `--skip-download --skip-results-upload`.
  - OWASP ZAP runs with `-silent` (disables `callhome` telemetry), `-dir "$TOOLS_DIR/zap-home"` (`0700` under `umask 077`), `telemetry.enabled=false`, all `start.*=false`, and a per-run random `0600` API key deleted on exit. Per-run ZAP session databases (`$TOOLS_DIR/zap-home/session`) and runtime config (`$TOOLS_DIR/zap-home/config.xml`) are deleted automatically after Area 5 finishes or on `SIGINT`/`SIGTERM`.
  - Area 6 compiles fuzz targets offline (`CARGO_NET_OFFLINE=true cargo +nightly --offline fuzz build`) from `$TOOLS_DIR/fuzz-cargo`.
- **Why online `pnpm audit` is not run:** online `pnpm audit` transmits the repository dependency graph to the public npm registry. Web dependencies are audited offline via `osv-scanner --offline` (local npm OSV database), `trivy fs --scanners vuln --include-dev-deps --skip-db-update`, and offline inspection of `apps/web/pnpm-lock.yaml`.
- **Docker-less Area 4 methodology:** hosts without a Docker daemon still audit container layers by scanning every digest-pinned image referenced in `Dockerfile`, `compose.yaml`, and `compose.https.yaml` via `trivy image --image-src remote` (passing `--platform linux/amd64` for `debian:bookworm-slim` so the remote base image matches the `binary-amd64` Debian package indexes), then synthesizing the full post-`apt-get upgrade` + `ca-certificates` Debian Bookworm (`linux/amd64`) runtime rootfs (`scripts/security-scan/bookworm_overlay.py`) from the base image's package list and cached Debian `binary-amd64` `Packages.xz` indexes (populated during the pre-release refresh) for `trivy rootfs`, and pairing those results with Area 1's application lockfile scans (`Cargo.lock` and `apps/web/pnpm-lock.yaml`). `trivy-image-debian_bookworm-slim.json` reflects the un-upgraded `linux/amd64` base image only; `trivy-bookworm-runtime-rootfs.json` reflects the upgraded `linux/amd64` runtime OS package set matching the built container image (and is omitted with a warning if the base image report or Debian indexes are unavailable). Runtime filesystem permissions produced only during `docker build` are verified statically from `Dockerfile` rather than from a locally built image tarball.
- **Filesystem isolation:** `XDG_*`, `CARGO_HOME`, `TRIVY_CACHE_DIR`, `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`, `SEMGREP_SETTINGS_FILE`, `UV_CACHE_DIR`, `COREPACK_HOME`, `-Djava.util.prefs.userRoot`, and Area 6's `fuzz-rustup`/`fuzz-cargo` all point inside `$TOOLS_DIR`. Large temporary build directories (`target-clippy.*`, `fuzz-work.*`) are removed automatically on exit, `SIGINT`, or `SIGTERM`.

## User-Level Tools Directory Layout

```text
$TOOLS_DIR/
├── bin/               # cargo-audit, cargo-deny, osv-scanner, trivy, gitleaks, trufflehog, hadolint, shellcheck, uv
├── venvs/             # semgrep/, checkov/ (installed via uv)
├── jre/               # portable Temurin JRE 21 (for ZAP)
├── zap/               # OWASP ZAP cross-platform jar & plugins (includes plugin/openapi-beta-58.zap)
├── zap-home/          # isolated ZAP home directory (mode 0700, never ~/.ZAP; session/ removed after run)
├── rules/             # shallow clone of semgrep/semgrep-rules
├── advisory-db/       # shallow clone of RustSec/advisory-db
├── cargo/             # isolated CARGO_HOME (cargo fetch --locked + cargo-deny fetch db)
├── fuzz-rustup/       # private nightly toolchain for cargo-fuzz
├── fuzz-cargo/        # private CARGO_HOME holding cargo-fuzz and pre-fetched fuzz crates
├── cache/             # xdg-*, osv-scanner, trivy, pnpm-store, uv, corepack, java-prefs, debian-bookworm
├── web-check/         # optional offline copy of apps/web with frozen node_modules
└── mirror.git/        # self-contained bare mirror with all remote branches (for Area 3)
```

## From-Scratch Setup on a Clean Linux Host

Run these steps once from the repository root on a clean Linux `x86_64` host. Host prerequisites: a C and C++ build toolchain (`cc`/`c++`, e.g. `build-essential` or equivalent, required to build `cargo-audit`, `cargo-fuzz`, and `libfuzzer-sys`), `curl`, `git`, `tar`, `xz`, `sha256sum`, `python3` (>= 3.10), `node` (>= 22), `pnpm` (or Corepack), `cargo`, `rustc`, `rustup`, and (only if running the optional Area 5 cross-workspace check or a local PostgreSQL preview) `psql` / PostgreSQL.

### 1. Create the isolated tools directory and bootstrap environment

```bash
export TOOLS_DIR="${SECURITY_SCAN_TOOLS_DIR:-$HOME/work/security-scan}"
mkdir -p \
  "$TOOLS_DIR/bin" \
  "$TOOLS_DIR/venvs" \
  "$TOOLS_DIR/jre" \
  "$TOOLS_DIR/zap" \
  "$TOOLS_DIR/zap-home" \
  "$TOOLS_DIR/rules" \
  "$TOOLS_DIR/cargo" \
  "$TOOLS_DIR/fuzz-rustup" \
  "$TOOLS_DIR/fuzz-cargo" \
  "$TOOLS_DIR/cache/downloads" \
  "$TOOLS_DIR/cache/xdg-cache" \
  "$TOOLS_DIR/cache/xdg-config" \
  "$TOOLS_DIR/cache/xdg-data" \
  "$TOOLS_DIR/cache/osv-scanner" \
  "$TOOLS_DIR/cache/trivy" \
  "$TOOLS_DIR/cache/uv" \
  "$TOOLS_DIR/cache/corepack" \
  "$TOOLS_DIR/cache/java-prefs" \
  "$TOOLS_DIR/cache/pnpm-store" \
  "$TOOLS_DIR/cache/debian-bookworm"
chmod 700 "$TOOLS_DIR/zap-home"

export XDG_CACHE_HOME="$TOOLS_DIR/cache/xdg-cache"
export XDG_CONFIG_HOME="$TOOLS_DIR/cache/xdg-config"
export XDG_DATA_HOME="$TOOLS_DIR/cache/xdg-data"
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$TOOLS_DIR/cache/osv-scanner"
export TRIVY_CACHE_DIR="$TOOLS_DIR/cache/trivy"
export TRIVY_DISABLE_TELEMETRY=true
export UV_CACHE_DIR="$TOOLS_DIR/cache/uv"
export UV_NO_TELEMETRY=1
export CARGO_HOME="$TOOLS_DIR/cargo"
export COREPACK_HOME="$TOOLS_DIR/cache/corepack"
export SEMGREP_SEND_METRICS=off
export SEMGREP_ENABLE_VERSION_CHECK=0
export TRUFFLEHOG_NO_UPDATE=true
export DISABLE_TELEMETRY=1
export DO_NOT_TRACK=1
```

### 2. Install scanner binaries at the tested versions

```bash
DL="$TOOLS_DIR/cache/downloads"

# uv 0.13.13
curl -fsSL -o "$DL/uv.tar.gz" \
  "https://github.com/astral-sh/uv/releases/download/0.13.13/uv-x86_64-unknown-linux-gnu.tar.gz"
printf '%s  %s\n' "f5721ccf97321af0b405ca7d615a830a332848e3dfb293bcd93e95c829ab37a9" "$DL/uv.tar.gz" | sha256sum -c -
tar -xzf "$DL/uv.tar.gz" -C "$DL"
install -m 0755 "$DL/uv-x86_64-unknown-linux-gnu/uv" "$TOOLS_DIR/bin/uv"
install -m 0755 "$DL/uv-x86_64-unknown-linux-gnu/uvx" "$TOOLS_DIR/bin/uvx"

# cargo-audit 0.23.0 (built via cargo into $TOOLS_DIR/bin)
cargo install --locked --root "$TOOLS_DIR" --version 0.23.0 cargo-audit

# cargo-deny 0.22.3
curl -fsSL -o "$DL/cargo-deny.tar.gz" \
  "https://github.com/EmbarkStudios/cargo-deny/releases/download/0.22.3/cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz"
printf '%s  %s\n' "f035cdae94653ba549241b4ef9e442b35649e9f7f5c1ee462381571763a9ff8c" "$DL/cargo-deny.tar.gz" | sha256sum -c -
tar -xzf "$DL/cargo-deny.tar.gz" -C "$DL"
install -m 0755 "$DL/cargo-deny-0.22.3-x86_64-unknown-linux-musl/cargo-deny" "$TOOLS_DIR/bin/cargo-deny"

# osv-scanner 2.7.1
curl -fsSL -o "$DL/osv-scanner" \
  "https://github.com/google/osv-scanner/releases/download/v2.7.1/osv-scanner_linux_amd64"
printf '%s  %s\n' "fb7dab19a8bd9bbe5c3189f09d4b7ee1820c9553a23bac202648a56efd2f6ee8" "$DL/osv-scanner" | sha256sum -c -
install -m 0755 "$DL/osv-scanner" "$TOOLS_DIR/bin/osv-scanner"

# trivy 0.77.0
curl -fsSL -o "$DL/trivy.tar.gz" \
  "https://github.com/aquasecurity/trivy/releases/download/v0.77.0/trivy_0.77.0_Linux-64bit.tar.gz"
printf '%s  %s\n' "c9504e6ff8184b91e8e7266c84ad8538f76347f1e5488e07cb083855883cd9a6" "$DL/trivy.tar.gz" | sha256sum -c -
mkdir -p "$DL/trivy-unpack"
tar -xzf "$DL/trivy.tar.gz" -C "$DL/trivy-unpack"
install -m 0755 "$DL/trivy-unpack/trivy" "$TOOLS_DIR/bin/trivy"

# gitleaks 8.30.1
curl -fsSL -o "$DL/gitleaks.tar.gz" \
  "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/gitleaks_8.30.1_linux_x64.tar.gz"
printf '%s  %s\n' "551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb" "$DL/gitleaks.tar.gz" | sha256sum -c -
mkdir -p "$DL/gitleaks-unpack"
tar -xzf "$DL/gitleaks.tar.gz" -C "$DL/gitleaks-unpack"
install -m 0755 "$DL/gitleaks-unpack/gitleaks" "$TOOLS_DIR/bin/gitleaks"

# trufflehog 3.100.1
curl -fsSL -o "$DL/trufflehog.tar.gz" \
  "https://github.com/trufflesecurity/trufflehog/releases/download/v3.100.1/trufflehog_3.100.1_linux_amd64.tar.gz"
printf '%s  %s\n' "b2460688116f29ce33f1afe16d14fef3fa3db928e74ba55a6c9fed392c60ad69" "$DL/trufflehog.tar.gz" | sha256sum -c -
mkdir -p "$DL/trufflehog-unpack"
tar -xzf "$DL/trufflehog.tar.gz" -C "$DL/trufflehog-unpack"
install -m 0755 "$DL/trufflehog-unpack/trufflehog" "$TOOLS_DIR/bin/trufflehog"

# hadolint 2.16.1
curl -fsSL -o "$DL/hadolint" \
  "https://github.com/hadolint/hadolint/releases/download/v2.16.1/hadolint-linux-x86_64"
printf '%s  %s\n' "a61d39d96e6567f80066a978f37374116392ebae7024f1e09130eb1c96402244" "$DL/hadolint" | sha256sum -c -
install -m 0755 "$DL/hadolint" "$TOOLS_DIR/bin/hadolint"

# shellcheck 0.12.0
curl -fsSL -o "$DL/shellcheck.tar.xz" \
  "https://github.com/koalaman/shellcheck/releases/download/v0.12.0/shellcheck-v0.12.0.linux.x86_64.tar.xz"
printf '%s  %s\n' "28827970d4166f58329182a0593f506ea54b40e34f18414ff43392baff9dc754" "$DL/shellcheck.tar.xz" | sha256sum -c -
tar -xJf "$DL/shellcheck.tar.xz" -C "$DL"
install -m 0755 "$DL/shellcheck-v0.12.0/shellcheck" "$TOOLS_DIR/bin/shellcheck"
```

### 3. Install isolated Python virtualenvs (`semgrep` and `checkov`)

```bash
"$TOOLS_DIR/bin/uv" venv "$TOOLS_DIR/venvs/semgrep"
"$TOOLS_DIR/bin/uv" pip install --python "$TOOLS_DIR/venvs/semgrep/bin/python" "semgrep==1.189.0"

"$TOOLS_DIR/bin/uv" venv "$TOOLS_DIR/venvs/checkov"
"$TOOLS_DIR/bin/uv" pip install --python "$TOOLS_DIR/venvs/checkov/bin/python" "checkov==3.4.14"
```

### 4. Install portable Temurin JRE 21 and OWASP ZAP 2.17.1 (with OpenAPI add-on)

```bash
DL="$TOOLS_DIR/cache/downloads"

# Adoptium Temurin JRE 21.0.13.1+2
curl -fsSL -o "$DL/jre21.tar.gz" \
  "https://github.com/adoptium/temurin21-binaries/releases/download/jdk-21.0.13.1%2B2/OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz"
printf '%s  %s\n' "18f44fab9065217f3ba61d0eef8a7b5f3c3713aa7293001b0d4ac10ede3850f0" "$DL/jre21.tar.gz" | sha256sum -c -
rm -rf "$TOOLS_DIR/jre" && mkdir -p "$TOOLS_DIR/jre"
tar -xzf "$DL/jre21.tar.gz" --strip-components=1 -C "$TOOLS_DIR/jre"

# OWASP ZAP 2.17.1 Cross-Platform (bundles plugin/openapi-beta-58.zap, replacer, spider, pscanrules)
curl -fsSL -o "$DL/zap.zip" \
  "https://github.com/zaproxy/zaproxy/releases/download/v2.17.1/ZAP_2.17.1_Crossplatform.zip"
printf '%s  %s\n' "128968bed4afebc7bc4d6170d34d31927f69e2b52913b164450c8567eef7100e" "$DL/zap.zip" | sha256sum -c -
rm -rf "$DL/zap-unpack" "$TOOLS_DIR/zap"
mkdir -p "$DL/zap-unpack"
python3 -m zipfile -e "$DL/zap.zip" "$DL/zap-unpack"
mv "$DL/zap-unpack/ZAP_2.17.1" "$TOOLS_DIR/zap"

# Confirm the OpenAPI add-on is present (bundled in Crossplatform zip).
# If using a minimal ZAP archive without openapi-*.zap, install it once under zap-home:
#   (umask 077 && "$TOOLS_DIR/jre/bin/java" "-Djava.util.prefs.userRoot=$TOOLS_DIR/cache/java-prefs" \
#     -jar "$TOOLS_DIR/zap/zap-2.17.1.jar" -cmd -dir "$TOOLS_DIR/zap-home" -addoninstall openapi)
ls -1 "$TOOLS_DIR/zap/plugin"/openapi-*.zap
```

Pinned SHA-256 digest sources for Sections 2 and 4:

- `uv 0.13.13`: `uv-x86_64-unknown-linux-gnu.tar.gz.sha256` published in `astral-sh/uv` release `0.13.13` (matches GitHub asset digest).
- `cargo-deny 0.22.3`: `cargo-deny-0.22.3-x86_64-unknown-linux-musl.tar.gz.sha256` published in `EmbarkStudios/cargo-deny` release `0.22.3` (matches GitHub asset digest).
- `osv-scanner 2.7.1`: `osv-scanner_SHA256SUMS` published in `google/osv-scanner` release `v2.7.1` (matches GitHub asset digest).
- `trivy 0.77.0`: `trivy_0.77.0_checksums.txt` published in `aquasecurity/trivy` release `v0.77.0` (matches GitHub asset digest).
- `gitleaks 8.30.1`: `gitleaks_8.30.1_checksums.txt` published in `gitleaks/gitleaks` release `v8.30.1` (matches GitHub asset digest).
- `trufflehog 3.100.1`: `trufflehog_3.100.1_checksums.txt` published in `trufflesecurity/trufflehog` release `v3.100.1` (matches GitHub asset digest).
- `hadolint 2.16.1`: `checksums.sha256` published in `hadolint/hadolint` release `v2.16.1` (matches GitHub asset digest).
- `shellcheck 0.12.0`: GitHub release asset `digest` on `koalaman/shellcheck` release `v0.12.0` (`shellcheck-v0.12.0.linux.x86_64.tar.xz`).
- `Adoptium Temurin JRE 21.0.13.1+2`: `OpenJDK21U-jre_x64_linux_hotspot_21.0.13.1_2.tar.gz.sha256.txt` published in `adoptium/temurin21-binaries` release `jdk-21.0.13.1+2` (matches GitHub asset digest).
- `OWASP ZAP 2.17.1`: GitHub release asset `digest` on `zaproxy/zaproxy` release `v2.17.1` (`ZAP_2.17.1_Crossplatform.zip`).

### 5. Install isolated Area 6 fuzz toolchain and pre-populate offline fuzz crates

```bash
# Private nightly Rust toolchain (rustc 1.102.0-nightly) and cargo-fuzz 0.13.2
RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" rustup toolchain install nightly-2026-12-09 --profile minimal
RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" rustup default nightly-2026-12-09
ln -sfn \
  "$TOOLS_DIR/fuzz-rustup/toolchains/nightly-2026-12-09-$(rustc -vV | awk '/^host:/ { print $2 }')" \
  "$TOOLS_DIR/fuzz-rustup/toolchains/nightly-$(rustc -vV | awk '/^host:/ { print $2 }')"

RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
  cargo +nightly install --locked --version 0.13.2 cargo-fuzz

# Pre-populate $TOOLS_DIR/fuzz-cargo so Area 6 builds completely offline (--offline)
mkdir -p "$TOOLS_DIR/fuzz-run/fuzz_targets"
python3 - scripts/security-scan/fuzz/Cargo.toml.in "$TOOLS_DIR/fuzz-run/Cargo.toml" "$(pwd)" <<'PY'
import sys
tmpl, out, src = sys.argv[1:4]
with open(tmpl, "r", encoding="utf-8") as fh:
    content = fh.read()
with open(out, "w", encoding="utf-8") as fh:
    fh.write(content.replace("@SRC_DIR@", src.replace("\\", "\\\\").replace('"', '\\"')))
PY
cp scripts/security-scan/fuzz/fuzz_targets/*.rs "$TOOLS_DIR/fuzz-run/fuzz_targets/"
(
  cd "$TOOLS_DIR/fuzz-run"
  RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
  CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
    cargo +nightly fetch
)
```

### 6. Initial fetch of offline databases, rule repos, caches, and bare git mirror

Run the steps in [Fetching and Refreshing Offline Databases Before a Release](#fetching-and-refreshing-offline-databases-before-a-release) below (they work for both first-time bootstrap and pre-release refresh), then verify the entire toolchain:

```bash
scripts/security-scan.sh --check-tools
```

## Fetching and Refreshing Offline Databases Before a Release

Run this block before every release scan with network access enabled for the refresh step. The scan itself runs offline except for the Docker-less Area 4 path (`trivy image --image-src remote`), which still reads public OCI registries during the scan:

```bash
export TOOLS_DIR="${SECURITY_SCAN_TOOLS_DIR:-$HOME/work/security-scan}"
export CARGO_HOME="$TOOLS_DIR/cargo"
export TRIVY_CACHE_DIR="$TOOLS_DIR/cache/trivy"
export TRIVY_DISABLE_TELEMETRY=true
export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$TOOLS_DIR/cache/osv-scanner"
export COREPACK_HOME="$TOOLS_DIR/cache/corepack"

# 1. RustSec advisory-db (for cargo-audit --no-fetch)
if [[ -d "$TOOLS_DIR/advisory-db/.git" ]]; then
  git -C "$TOOLS_DIR/advisory-db" pull --ff-only
else
  git clone --depth 1 https://github.com/RustSec/advisory-db.git "$TOOLS_DIR/advisory-db"
fi

# 2. cargo-deny offline advisory DB and workspace crate cache (for Area 1 & Area 2 clippy --offline)
"$TOOLS_DIR/bin/cargo-deny" --manifest-path Cargo.toml --config deny.toml fetch db
cargo fetch --locked

# 3. OSV offline vulnerability databases for crates.io and npm (for osv-scanner --offline)
"$TOOLS_DIR/bin/osv-scanner" scan source \
  --offline-vulnerabilities \
  --download-offline-databases \
  -L Cargo.lock \
  -L apps/web/pnpm-lock.yaml \
  >/dev/null || true

# 4. Trivy offline vulnerability DB and misconfiguration checks bundle
"$TOOLS_DIR/bin/trivy" image --download-db-only --skip-version-check
"$TOOLS_DIR/bin/trivy" config --skip-version-check --format json Dockerfile >/dev/null || true

# 5. Semgrep local open-source rules (never use --config auto)
if [[ -d "$TOOLS_DIR/rules/semgrep-rules/.git" ]]; then
  git -C "$TOOLS_DIR/rules/semgrep-rules" pull --ff-only
else
  git clone --depth 1 https://github.com/semgrep/semgrep-rules.git "$TOOLS_DIR/rules/semgrep-rules"
fi

# 6. Refresh Debian Bookworm binary-amd64 runtime package indexes (for Area 4 upgraded runtime rootfs synthesis)
python3 scripts/security-scan/bookworm_overlay.py --refresh-only "$TOOLS_DIR/cache/debian-bookworm"

# 7. Refresh bare git mirror of all branches (for Area 3 full-history secrets scan)
REPO_URL="$(git remote get-url origin)"
if [[ -d "$TOOLS_DIR/mirror.git" ]]; then
  git -C "$TOOLS_DIR/mirror.git" remote update --prune
else
  git clone --mirror "$REPO_URL" "$TOOLS_DIR/mirror.git"
fi

# 8. Refresh offline pnpm store & cached apps/web node_modules (for Area 2 offline tsc/eslint/AST)
rm -rf "$TOOLS_DIR/web-check" && mkdir -p "$TOOLS_DIR/web-check"
tar -C apps/web --exclude='./node_modules' -cf - . | tar -C "$TOOLS_DIR/web-check" -xf -
pnpm --dir "$TOOLS_DIR/web-check" install --frozen-lockfile --ignore-scripts --store-dir "$TOOLS_DIR/cache/pnpm-store"

# 9. Refresh Area 6 fuzz harness and offline crate cache against the current checkout
mkdir -p "$TOOLS_DIR/fuzz-run/fuzz_targets"
python3 - scripts/security-scan/fuzz/Cargo.toml.in "$TOOLS_DIR/fuzz-run/Cargo.toml" "$(pwd)" <<'PY'
import sys
tmpl, out, src = sys.argv[1:4]
with open(tmpl, "r", encoding="utf-8") as fh:
    content = fh.read()
with open(out, "w", encoding="utf-8") as fh:
    fh.write(content.replace("@SRC_DIR@", src.replace("\\", "\\\\").replace('"', '\\"')))
PY
rm -f "$TOOLS_DIR/fuzz-run/fuzz_targets/"*.rs "$TOOLS_DIR/fuzz-run/Cargo.lock"
cp scripts/security-scan/fuzz/fuzz_targets/*.rs "$TOOLS_DIR/fuzz-run/fuzz_targets/"
(
  cd "$TOOLS_DIR/fuzz-run"
  RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
  CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
    cargo +nightly fetch
)

# 10. Verify every tool, populated offline cache, and baseline config
scripts/security-scan.sh --check-tools
```

## Starting and Stopping the Area 5 Loopback Target

Area 5 only accepts loopback `http://` targets (`127.0.0.1`, `localhost`, or `[::1]`) running the seeded approval-example preview (`APPROVAL_EXAMPLE=true`). Never run Area 5 against a production database or non-loopback host.

### Option A — Docker Compose (recommended when Docker is available)

```bash
export AREA5_PORT=6404
export AREA5_PROJECT="oc-sec-scan-$$"

OPEN_COMPLIANCE_PORT="$AREA5_PORT" \
  docker compose -p "$AREA5_PROJECT" -f compose.yaml -f deploy/compose/approval-example.yaml up --build -d

curl -fsS --retry 30 --retry-all-errors --retry-delay 1 "http://127.0.0.1:${AREA5_PORT}/api/health" >/dev/null

scripts/security-scan.sh \
  --area 5 \
  --target-url "http://127.0.0.1:${AREA5_PORT}" \
  --origin "http://127.0.0.1:${AREA5_PORT}"

# Stop and remove containers + scratch volumes when done
OPEN_COMPLIANCE_PORT="$AREA5_PORT" \
  docker compose -p "$AREA5_PROJECT" -f compose.yaml -f deploy/compose/approval-example.yaml down --volumes
```

### Option B — Direct loopback binary (Docker-less Linux host with local PostgreSQL)

```bash
export AREA5_PORT=6404
export AREA5_DB="oc_sec_scan_preview"
export AREA5_EVIDENCE_DIR="$(mktemp -d)"

# Build web assets and API binary
pnpm --dir apps/web build
cargo build --release --bin open-compliance-api

# Create a scratch PostgreSQL database (adjust admin connection flags as needed)
createdb "$AREA5_DB"

# Export DATABASE_URL in the environment (never pass it as a CLI argument)
export DATABASE_URL="postgres://127.0.0.1:5432/${AREA5_DB}"

APP_BIND="127.0.0.1:${AREA5_PORT}" \
APP_ORIGIN="http://127.0.0.1:${AREA5_PORT}" \
APPROVAL_EXAMPLE="true" \
WEB_DIST="apps/web/dist" \
OPEN_COMPLIANCE_EVIDENCE_DIRECTORY="$AREA5_EVIDENCE_DIR" \
  target/release/open-compliance-api > "$AREA5_EVIDENCE_DIR/server.log" 2>&1 &
AREA5_PID="$!"

curl -fsS --retry 30 --retry-all-errors --retry-delay 1 "http://127.0.0.1:${AREA5_PORT}/api/health" >/dev/null

# Run Area 5 (passing --api-bin alongside DATABASE_URL enables the 5.3 cross-workspace 404 check)
scripts/security-scan.sh \
  --area 5 \
  --target-url "http://127.0.0.1:${AREA5_PORT}" \
  --origin "http://127.0.0.1:${AREA5_PORT}" \
  --api-bin target/release/open-compliance-api

# Stop the loopback target and remove scratch state
kill "$AREA5_PID" 2>/dev/null || true
wait "$AREA5_PID" 2>/dev/null || true
unset DATABASE_URL
dropdb --if-exists "$AREA5_DB"
rm -rf "$AREA5_EVIDENCE_DIR"
```

## Pre-Release Re-Run Commands

Run static, dependency, secret, container/IaC, and fuzz scans against a clean commit archive:

```bash
scripts/security-scan.sh \
  --all \
  --commit HEAD \
  --mirror-repo "$HOME/work/security-scan/mirror.git" \
  --out-dir "$HOME/work/security-scan/reports/release-$(date -u +%Y%m%d)"
```

Run a subset of areas (repeatable):

```bash
scripts/security-scan.sh --area 1 --area 3 --area 4 --commit HEAD
```

Run Area 6 with a custom per-target fuzz duration (default `120` seconds):

```bash
scripts/security-scan.sh --area 6 --fuzz-seconds 180
```

Run the self-tests for the Python scan helpers (stdlib only, no extra packages):

```bash
python3 -m unittest discover -s scripts/security-scan -v
```

Note on Area 6 scope: `--area 6` builds an isolated per-run scratch harness under `$TOOLS_DIR/fuzz-work.*` (reusing `$TOOLS_DIR/fuzz-run/corpus` and `Cargo.lock` without modifying `$TOOLS_DIR/fuzz-run/Cargo.toml`) from `scripts/security-scan/fuzz/` targeting the public parser entrypoints (`prowler_imports::parser::parse_stream`, `evidence_documents::{verify_import_file, attachment}`, `evidence_retention::redactions::redact_csv_terms_bounded`, `change_records::csv_import::parse_*`, and `platform_migration::{parse_ciso_backup_archive, parse_drata_snapshot, convert_policy_html}`) without modifying the repository tree. Internal `pub(crate)` parsers (`vulnerabilities::import::parse_csv`, `change_records::csv_import::analyze_csv`, and `framework_packs::format::{parse_json, parse_csv}`) can also be fuzzed via a scratch copy or once exposed through public fuzz wrappers.

## Reading the Output Reports

Each run writes structured output under `<out-dir>/area<1..6>/`:

- **`area1/`**
  - `cargo-audit.json` / `.txt`: RustSec vulnerabilities, unmaintained, unsound, and yanked crates.
  - `cargo-deny.jsonl` / `.txt`: Advisory, license, ban/duplicate, and registry source diagnostics (JSONL is captured from `stderr`).
  - `osv-scanner.json`: Offline OSV matches across both `Cargo.lock` and `apps/web/pnpm-lock.yaml`.
  - `trivy-fs-vuln.json` & `trivy-fs-vuln-with-dev.json`: Production-only vs production+dev vulnerability split.
  - `web-lockfile-audit.json`: Unpinned specifiers, deprecated packages, non-registry resolutions (inline flow-mapping and multi-line YAML `tarball`, `type: git`, `repo`, `commit`, `directory`), and missing integrity hashes.
- **`area2/`**
  - `semgrep.json`: SAST findings across Rust, TypeScript/JavaScript, Dockerfile, YAML, and Bash. Focus first on `category: security` hits (non-security `i18next` portability hits are expected in an English-only UI).
  - `clippy-summary.json`, `clippy-prod.jsonl`, `clippy-all-targets.jsonl`: Separates production (`--lib --bins`) lints from test-only targets. Check `panic`, `unwrap_used`, `expect_used`, `indexing_slicing`, `cast_*`, and `undocumented_unsafe_blocks` in `prod`.
  - `unsafe-audit.json`: Exact count and `file:line` list of every `unsafe` keyword in `apps/api/**/*.rs` (comment-, string-, and char/byte-literal-stripped).
  - `tsc-baseline.txt`, `eslint-baseline.txt`, `tsc-strict.txt`, `ts-ast-audit.json`: Baseline check status, strictest `tsc` diagnostics, and AST counts for `any`, double-casts, risky `as` casts, non-null assertions, and DOM/URL/storage sinks.
- **`area3/`**
  - `gitleaks-tree.json` & `gitleaks-history.json`: Redacted matches against `.gitleaks.toml`. Any non-empty result requires immediate local inspection (`git show <sha>:<path>`) and credential rotation if live.
  - `trufflehog-tree.jsonl` & `trufflehog-history.jsonl`: Unverified candidate detectors across working tree and bare history; inspect every new hit locally without external verification.
- **`area4/`**
  - `trivy-image-*.json` & `trivy-bookworm-runtime-rootfs.json`: Per-image OS and library CVEs; `trivy-image-debian_bookworm-slim.json` scans the un-upgraded `linux/amd64` base image only, while `trivy-bookworm-runtime-rootfs.json` scans the full post-`apt-get upgrade` + `ca-certificates` `linux/amd64` runtime OS package set matching the built image (and is omitted with a warning if the base report or Debian indexes are unavailable). Separate `FixedVersion`-present (actionable) from `will_not_fix`/unfixed entries.
  - `trivy-config.json`, `hadolint.json`, `checkov/results_json.json`, `shellcheck-deploy.json`: Dockerfile, CloudFormation, Compose secret/config, and deployment shell script checks.
- **`area5/`**
  - `dynamic-check.json`: Deterministic pass/fail results for unauthenticated probes, duplicate cookies, token-route rejection, role-switch session revocation (`role_switch_revokes_old_token`), role RBAC matrix, optional cross-workspace `404` parity, upload/download header hardening, security headers, CSRF, and CORS.
  - `zap/zap-summary.json` & `zap/alerts-<role>.json`: Confirm `session_alive_after: true` and `authenticated_200_ok: true` for every signed-in role before interpreting alert counts. Known false positive: ZAP rule `10096` (Unix timestamp disclosure) flags floating-point OKLab color matrix constant `.2104542553` in the compiled web bundle.
- **`area6/`**
  - `logs/<target>.log`: Final libFuzzer stats (`stat::number_of_executed_units`, `cov`, `ft`, `peak_rss_mb`) and any crash or timeout traces.
  - `artifacts/`: Empty when clean; contains minimal crashing or timeout inputs if any target fails.

## Reviewing and Updating Baseline Configs

Every exception in the committed scanner configs carries an inline `# Reason:` comment and review date:

- **`deny.toml`**: Remove temporary `ignore` entries as soon as the corresponding crate is upgraded (for example `serde_json` and `lettre` tracked in `IAN-642`). Never add a broad wildcard or unreviewed license; re-run `cargo-deny --offline check` after every edit.
- **`.gitleaks.toml`**: Keep allowlists **regex-only** (never add broad `paths` exemptions, because Gitleaks skips allowlisted paths completely before scanning). Full-line anchor contextual code allowlists (`^...$`) and place synthetic token sentinels under `regexTarget = "secret"` or `"match"` so they never mask a real secret on the same line.
- **`.semgrepignore`**: Exclude only build, dependency, and generated output directories (`target/`, `apps/web/dist/`, `apps/web/node_modules/`, `apps/web/src/generated/`). Never ignore handwritten source files.
- **`.trivyignore`**: Suppress only verified false positives or documented accepted risks (`CVE-2023-49092`, `CVE-2023-45853`). Do not suppress patchable real vulnerabilities.
- **`.hadolint.yaml`**: Document any ignored Dockerfile rule with the operational rationale (`DL3008` for unpinned `ca-certificates` updates on rebuild).
