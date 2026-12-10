# Security Scan Runbook

`scripts/security-scan.sh` runs all six Open Compliance security scan areas locally on a build host with zero telemetry, zero cloud uploads, and zero modifications to system packages or the repository tree.

## Scan Areas and Tested Tool Versions

All binaries, virtualenvs, rule repositories, vulnerability databases, and caches live under a single user-level directory (`--tools-dir`, default `$HOME/work/security-scan`).

| Area | Scope | Tools and Tested Versions |
|---|---|---|
| **1 — Dependencies** | `Cargo.lock` and `apps/web/pnpm-lock.yaml` CVEs, unmaintained/yanked crates, licenses, sources, lockfile hygiene | `cargo-audit` `0.23.0` (RustSec `advisory-db`), `cargo-deny` `0.22.3`, `osv-scanner` `2.7.1` (`osv-scalibr` `0.5.3`), `trivy` `0.77.0`, Python `3.12.3` offline lockfile analyzer |
| **2 — Static Analysis** | Offline SAST, Rust strict/pedantic Clippy (`--lib --bins` and `--all-targets`), exhaustive `unsafe` audit, strict `tsc` overlay, TypeScript AST sink audit | `semgrep` `1.189.0` (local open-source `semgrep-rules`), `cargo-clippy` `0.1.95` (`rustc` `1.95.0`), `tsc` `5.9.3`, `eslint` `10.16.0`, `node` `v24.23.0`, `pnpm` `11.25.0` |
| **3 — Secrets** | Working tree and full git history across all branches | `gitleaks` `8.30.1`, `trufflehog` `3.100.1` |
| **4 — Containers & Deployment IaC** | Digest-pinned OCI images, Debian Bookworm runtime apt overlay, Dockerfile, Compose overlays, CloudFormation, deployment scripts | `trivy` `0.77.0` (`image --image-src remote`, `rootfs`, `config`), `hadolint` `2.16.1`, `checkov` `3.4.14`, `shellcheck` `0.12.0` |
| **5 — Dynamic Scan** | Live loopback instance auth/session, OpenAPI RBAC across all roles, optional cross-workspace isolation, upload/download hardening, security headers, CSRF, CORS, passive OpenAPI + spider scan | Inline Python `3.12.3` stdlib verifier, OWASP ZAP `2.17.1` on Adoptium Temurin JRE `21.0.13.1+2` |
| **6 — Parser Fuzzing** | Memory safety, panic resilience, and algorithmic bounds on untrusted file parsers | `cargo-fuzz` `0.13.2` (`libfuzzer-sys` `0.4`) on isolated `rustc` `1.102.0-nightly` + AddressSanitizer |

Supporting bootstrap tool: `uv` `0.13.13` (creates isolated Python virtualenvs for `semgrep` and `checkov` without system `pip` or `apt-get`).

## Offline, Privacy, and Host-Isolation Guarantees

- **Nothing leaves the host.** Source files, dependency graphs, candidate secrets, and findings are never uploaded.
  - `SEMGREP_SEND_METRICS=off`, `SEMGREP_ENABLE_VERSION_CHECK=0`, `--metrics=off --disable-version-check` against local `semgrep-rules` (never `--config auto`).
  - `TRIVY_DISABLE_TELEMETRY=true`, `--skip-db-update --skip-version-check` (and `--skip-check-update` on `config`).
  - `cargo-audit --no-fetch`, `cargo-deny --offline`, `osv-scanner --offline`.
  - `trufflehog --no-verification --no-update` (candidate credentials are never sent to third-party verification endpoints).
  - `unset BC_API_KEY PRISMA_API_URL`, `BC_SKIP_MAPPING=TRUE`, `CHECKOV_RUN_SCA_PACKAGE_SCAN_V2=FALSE`, `DISABLE_TELEMETRY=1`, `DO_NOT_TRACK=1`, `--skip-download --skip-results-upload`.
  - OWASP ZAP runs with `-silent` (disables `callhome` telemetry), `-dir "$TOOLS_DIR/zap-home"`, `telemetry.enabled=false`, all `start.*=false`, and a per-run random `0600` API key deleted on exit.
- **Why online `pnpm audit` is not run:** online `pnpm audit` transmits the repository dependency graph to the public npm registry. Web dependencies are audited offline via `osv-scanner --offline` (local npm OSV database), `trivy fs --scanners vuln --include-dev-deps --skip-db-update`, and offline inspection of `apps/web/pnpm-lock.yaml`.
- **Docker-less Area 4 methodology:** hosts without a Docker daemon still audit container layers by scanning every digest-pinned image referenced in `Dockerfile`, `compose.yaml`, and `compose.https.yaml` via `trivy image --image-src remote`, synthesizing a Debian Bookworm rootfs overlay for the packages added by `Dockerfile` (`ca-certificates`, `openssl`, `libssl3`) from public Debian `Packages.xz` indexes for `trivy rootfs`, and pairing those results with Area 1's application lockfile scans (`Cargo.lock` and `apps/web/pnpm-lock.yaml`). Runtime filesystem permissions produced only during `docker build` are therefore verified statically from `Dockerfile` rather than from a locally built image tarball.
- **Filesystem isolation:** `XDG_*`, `CARGO_HOME`, `TRIVY_CACHE_DIR`, `OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY`, `SEMGREP_SETTINGS_FILE`, `UV_CACHE_DIR`, `COREPACK_HOME`, `JAVA_TOOL_OPTIONS`, and Area 6's `fuzz-rustup`/`fuzz-cargo` all point inside `$TOOLS_DIR`. Large temporary build directories (`target-clippy.*`, `fuzz-run/target`) are removed automatically on exit.

## User-Level Tools Directory Layout

Prepare `$TOOLS_DIR` (default `$HOME/work/security-scan`) once on the build host, then refresh databases before each release:

```text
$TOOLS_DIR/
├── bin/               # cargo-audit, cargo-deny, osv-scanner, trivy, gitleaks, trufflehog, hadolint, shellcheck, uv
├── venvs/             # semgrep/, checkov/ (installed via uv)
├── jre/               # portable Temurin JRE 21 (for ZAP)
├── zap/               # OWASP ZAP cross-platform jar & plugins
├── zap-home/          # isolated ZAP home directory (never ~/.ZAP)
├── rules/             # shallow clone of semgrep/semgrep-rules
├── advisory-db/       # shallow clone of RustSec/advisory-db
├── cargo/             # isolated CARGO_HOME (cargo fetch --locked + cargo-deny fetch advisories)
├── fuzz-rustup/       # private nightly toolchain for cargo-fuzz
├── fuzz-cargo/        # private CARGO_HOME holding cargo-fuzz
├── cache/             # xdg-*, osv-scanner, trivy, pnpm-store, uv, corepack, debian-bookworm
├── web-check/         # optional offline copy of apps/web with frozen node_modules
└── mirror.git/        # self-contained bare mirror with all remote branches (for Area 3)
```

Verify that every binary, database, and baseline config is ready:

```bash
scripts/security-scan.sh --check-tools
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

Run a single area (repeatable):

```bash
scripts/security-scan.sh --area 1 --area 3 --area 4 --commit HEAD
```

Run Area 5 against a running loopback preview instance (only loopback targets are accepted):

```bash
# Optional: export DATABASE_URL in the environment (never on the command line)
# and pass --api-bin <path> to include the cross-workspace 404 isolation probe.
scripts/security-scan.sh \
  --area 5 \
  --target-url http://127.0.0.1:6404 \
  --origin http://127.0.0.1:4380
```

Run Area 6 with a custom per-target fuzz duration (default `120` seconds):

```bash
scripts/security-scan.sh --area 6 --fuzz-seconds 180
```

Note on Area 6 scope: `--area 6` builds an isolated scratch harness under `$TOOLS_DIR/fuzz-run` targeting the public parser entrypoints (`prowler_imports::parser::parse_stream`, `evidence_documents::{verify_import_file, attachment}`, `evidence_retention::redactions::redact_csv_terms_bounded`, `change_records::csv_import::parse_*`, and `platform_migration::{parse_ciso_backup_archive, parse_drata_snapshot, convert_policy_html}`) without modifying the repository tree. Internal `pub(crate)` parsers (`vulnerabilities::import::parse_csv`, `change_records::csv_import::analyze_csv`, and `framework_packs::format::{parse_json, parse_csv}`) can also be fuzzed via a scratch copy or once exposed through public fuzz wrappers.

## Reading the Output Reports

Each run writes structured output under `<out-dir>/area<1..6>/`:

- **`area1/`**
  - `cargo-audit.json` / `.txt`: RustSec vulnerabilities, unmaintained, unsound, and yanked crates.
  - `cargo-deny.jsonl` / `.txt`: Advisory, license, ban/duplicate, and registry source diagnostics (JSONL is captured from `stderr`).
  - `osv-scanner.json`: Offline OSV matches across both `Cargo.lock` and `apps/web/pnpm-lock.yaml`.
  - `trivy-fs-vuln.json` & `trivy-fs-vuln-with-dev.json`: Production-only vs production+dev vulnerability split.
  - `web-lockfile-audit.json`: Unpinned specifiers, deprecated packages, non-registry resolutions, and missing integrity hashes.
- **`area2/`**
  - `semgrep.json`: SAST findings across Rust, TypeScript/JavaScript, Dockerfile, YAML, and Bash. Focus first on `category: security` hits (non-security `i18next` portability hits are expected in an English-only UI).
  - `clippy-summary.json`, `clippy-prod.jsonl`, `clippy-all-targets.jsonl`: Separates production (`--lib --bins`) lints from test-only targets. Check `panic`, `unwrap_used`, `expect_used`, `indexing_slicing`, `cast_*`, and `undocumented_unsafe_blocks` in `prod`.
  - `unsafe-audit.json`: Exact count and `file:line` list of every `unsafe` keyword in `apps/api/**/*.rs` (comment- and string-stripped).
  - `tsc-baseline.txt`, `eslint-baseline.txt`, `tsc-strict.txt`, `ts-ast-audit.json`: Baseline check status, strictest `tsc` diagnostics, and AST counts for `any`, double-casts, risky `as` casts, non-null assertions, and DOM/URL/storage sinks.
- **`area3/`**
  - `gitleaks-tree.json` & `gitleaks-history.json`: Redacted matches against `.gitleaks.toml`. Any non-empty result requires immediate local inspection (`git show <sha>:<path>`) and credential rotation if live.
  - `trufflehog-tree.jsonl` & `trufflehog-history.jsonl`: Unverified candidate detectors across working tree and bare history; inspect every new hit locally without external verification.
- **`area4/`**
  - `trivy-image-*.json` & `trivy-bookworm-added-pkgs.json`: Per-image OS and library CVEs; separate `FixedVersion`-present (actionable) from `will_not_fix`/unfixed entries.
  - `trivy-config.json`, `hadolint.json`, `checkov/results_json.json`, `shellcheck-deploy.json`: Dockerfile, CloudFormation, Compose secret/config, and deployment shell script checks.
- **`area5/`**
  - `dynamic-check.json`: Deterministic pass/fail results for unauthenticated probes, duplicate cookies, token-route rejection, role RBAC matrix, optional cross-workspace `404` parity, upload/download header hardening, security headers, CSRF, and CORS.
  - `zap/zap-summary.json` & `zap/alerts-<role>.json`: Confirm `session_alive_after: true` and `authenticated_200_ok: true` for every signed-in role before interpreting alert counts. Known false positive: ZAP rule `10096` (Unix timestamp disclosure) flags floating-point OKLab color matrix constant `.2104542553` in the compiled web bundle.
- **`area6/`**
  - `logs/<target>.log`: Final libFuzzer stats (`stat::number_of_executed_units`, `cov`, `ft`, `peak_rss_mb`) and any crash or timeout traces.
  - `artifacts/`: Empty when clean; contains minimal crashing or timeout inputs if any target fails.

## Reviewing and Updating Baseline Configs

Every exception in the committed scanner configs carries an inline `# Reason:` comment and review date:

- **`deny.toml`**: Remove temporary `ignore` entries as soon as the corresponding crate is upgraded (for example `serde_json` and `lettre`). Never add a broad wildcard or unreviewed license; re-run `cargo-deny --offline check` after every edit.
- **`.gitleaks.toml`**: Keep allowlists **regex-only** (never add broad `paths` exemptions, because Gitleaks skips allowlisted paths completely before scanning). Add a narrow line-anchored regex only for verified synthetic test sentinels, never for real credentials.
- **`.semgrepignore`**: Exclude only build, dependency, and generated output directories (`target/`, `apps/web/dist/`, `apps/web/node_modules/`, `apps/web/src/generated/`). Never ignore handwritten source files.
- **`.trivyignore`**: Suppress only verified false positives or documented accepted risks (`CVE-2023-49092`, `CVE-2023-45853`). Do not suppress patchable real vulnerabilities.
- **`.hadolint.yaml`**: Document any ignored Dockerfile rule with the operational rationale (`DL3008` for unpinned `ca-certificates` updates on rebuild).
