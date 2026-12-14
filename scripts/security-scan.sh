#!/usr/bin/env bash
# Repeatable offline, telemetry-free security scan runner for Open Compliance.
# Covers all six audit areas:
#   Area 1: Dependencies (Rust Cargo.lock + Web apps/web/pnpm-lock.yaml, strictly offline)
#   Area 2: Static code analysis (Semgrep offline, Clippy strict dual pass, Rust unsafe audit, strict tsc + TS AST)
#   Area 3: Secrets (Gitleaks + TruffleHog --no-verification on working tree and full bare mirror history)
#   Area 4: Container images & deployment IaC (Trivy remote OCI + Bookworm overlay + config, Hadolint, Checkov, ShellCheck)
#   Area 5: Running instance dynamic scan (Python OpenAPI/RBAC/isolation/upload/header/CSRF/CORS verifier + headless OWASP ZAP)
#   Area 6: Parser fuzzing (isolated cargo-fuzz nightly + ASan against public parser entrypoints)
#
# See scripts/security-scan.md for prerequisites, tool versions, and report guide.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
HELPER_DIR="$SCRIPT_DIR/security-scan"
REPO_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"

TOOLS_DIR="${SECURITY_SCAN_TOOLS_DIR:-$HOME/work/security-scan}"
OUT_DIR=""
COMMIT_REF=""
MIRROR_REPO=""
TARGET_URL=""
ORIGIN_URL=""
SERVER_BIN=""
FUZZ_SECONDS=120
INCLUDE_RATE_LIMIT=0
REFRESH_DEBIAN_CACHE=0
CHECK_TOOLS_ONLY=0
RUN_ALL=0
AREAS=()

CLEANUP_PATHS=()
CLEANUP_DONE=0
FUZZ_PIDS=()
ZAP_PID=""
ZAP_PORT=""
ZAP_API_KEY_FILE=""
ZAP_HOME_USED=0

usage() {
  cat <<'EOF'
Usage: scripts/security-scan.sh [OPTIONS]

Run repeatable offline, zero-telemetry security scans for Open Compliance.

Selection (at least one required unless --check-tools is passed):
  --all                     Run areas 1, 2, 3, 4, 6 (and area 5 if --target-url is given)
  --area <1|2|3|4|5|6>      Run a specific scan area (may be repeated)
  --check-tools             Verify installed scanners, offline databases/caches, and configs

Options:
  --commit <sha>            Export a clean git archive of <sha> from this repo to scan
  --mirror-repo <path>      Bare git mirror repo for Area 3 history scans
                            (default: <tools-dir>/mirror.git)
  --target-url <url>        Loopback http:// base URL of running preview instance for Area 5
                            (e.g. http://127.0.0.1:6404)
  --origin <url>            Expected APP_ORIGIN header for Area 5 (default: --target-url)
  --api-bin <path>          Optional compiled open-compliance-api binary for Area 5
                            cross-workspace issue-access check (requires DATABASE_URL env var)
  --tools-dir <dir>         Isolated user-level tool/cache directory
                            (default: $SECURITY_SCAN_TOOLS_DIR or $HOME/work/security-scan)
  --out-dir <dir>           Output report directory
                            (default: <tools-dir>/reports/run-<UTC-timestamp>)
  --fuzz-seconds <sec>      Per-target fuzzing duration for Area 6 (default: 120)
  --refresh-debian-cache    Re-download Debian Bookworm Packages.xz indexes in Area 4
  --include-rate-limit      Include destructive POST /api/session burst test at end of Area 5
  -h, --help                Show this help text

Environment variables:
  DATABASE_URL              Optional (Area 5 cross-workspace check only; NEVER passed on CLI)
  SECURITY_SCAN_TOOLS_DIR   Default value for --tools-dir
EOF
}

log() {
  printf '[security-scan %s] %s\n' "$(date -u +%H:%M:%SZ)" "$*"
}

warn() {
  printf '[security-scan %s] WARN: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2
}

die() {
  printf '[security-scan %s] ERROR: %s\n' "$(date -u +%H:%M:%SZ)" "$*" >&2
  exit 1
}

resolve_abs_path() {
  python3 -c 'import os, sys; print(os.path.abspath(os.path.expanduser(sys.argv[1])))' "$1"
}

register_cleanup() {
  CLEANUP_PATHS+=("$1")
}

stop_fuzzers_if_running() {
  if [[ "${#FUZZ_PIDS[@]}" -eq 0 ]]; then
    return 0
  fi
  local pid alive
  for pid in "${FUZZ_PIDS[@]}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -TERM "$pid" 2>/dev/null || true
    fi
  done
  for _ in 1 2 3 4 5; do
    alive=0
    for pid in "${FUZZ_PIDS[@]}"; do
      if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
        alive=1
        break
      fi
    done
    [[ "$alive" -eq 0 ]] && break
    sleep 1
  done
  for pid in "${FUZZ_PIDS[@]}"; do
    if [[ -n "$pid" ]] && kill -0 "$pid" 2>/dev/null; then
      kill -KILL "$pid" 2>/dev/null || true
    fi
    wait "$pid" 2>/dev/null || true
  done
  FUZZ_PIDS=()
}

shutdown_zap_if_running() {
  if [[ -n "$ZAP_PID" ]] && kill -0 "$ZAP_PID" 2>/dev/null; then
    if [[ -n "$ZAP_PORT" ]] && [[ -n "$ZAP_API_KEY_FILE" ]] && [[ -r "$ZAP_API_KEY_FILE" ]]; then
      python3 - "$ZAP_PORT" "$ZAP_API_KEY_FILE" <<'PY' >/dev/null 2>&1 || true
import sys, urllib.request
port, key_path = sys.argv[1], sys.argv[2]
api_key = ""
with open(key_path, "r", encoding="utf-8") as fh:
    for line in fh:
        if line.startswith("api.key="):
            api_key = line.split("=", 1)[1].strip()
            break
if api_key:
    req = urllib.request.Request(
        f"http://127.0.0.1:{port}/JSON/core/action/shutdown/",
        headers={"X-ZAP-API-Key": api_key},
    )
    urllib.request.urlopen(req, timeout=10).read()
PY
    fi
    for _ in 1 2 3 4 5 6 7 8 9 10; do
      if ! kill -0 "$ZAP_PID" 2>/dev/null; then
        break
      fi
      sleep 1
    done
    if kill -0 "$ZAP_PID" 2>/dev/null; then
      kill "$ZAP_PID" 2>/dev/null || true
    fi
    wait "$ZAP_PID" 2>/dev/null || true
  fi
  ZAP_PID=""
  ZAP_PORT=""
  ZAP_API_KEY_FILE=""
}

cleanup_zap_session_data() {
  if [[ "$ZAP_HOME_USED" -eq 1 ]] && [[ -d "$TOOLS_DIR/zap-home" ]]; then
    rm -rf "$TOOLS_DIR/zap-home/session" "$TOOLS_DIR/zap-home/config.xml"
  fi
}

cleanup_on_exit() {
  if [[ "$CLEANUP_DONE" -eq 1 ]]; then
    return 0
  fi
  CLEANUP_DONE=1
  stop_fuzzers_if_running
  shutdown_zap_if_running
  cleanup_zap_session_data
  if [[ "${#CLEANUP_PATHS[@]}" -gt 0 ]]; then
    local p
    for p in "${CLEANUP_PATHS[@]}"; do
      if [[ -n "$p" ]] && [[ -e "$p" ]]; then
        rm -rf "$p"
      fi
    done
  fi
}

on_signal() {
  local sig="$1"
  local code="$2"
  warn "Received SIG${sig}; stopping child processes and cleaning temporary files..."
  cleanup_on_exit
  trap - "$sig" EXIT
  exit "$code"
}

trap cleanup_on_exit EXIT
trap 'on_signal INT 130' INT
trap 'on_signal TERM 143' TERM

while [[ $# -gt 0 ]]; do
  case "$1" in
    --all)
      RUN_ALL=1
      shift
      ;;
    --area)
      [[ $# -ge 2 ]] || die "--area requires an argument (1..6)"
      case "$2" in
        1|2|3|4|5|6) AREAS+=("$2") ;;
        *) die "invalid --area value: $2 (expected 1..6)" ;;
      esac
      shift 2
      ;;
    --commit)
      [[ $# -ge 2 ]] || die "--commit requires a git commit SHA or ref"
      COMMIT_REF="$2"
      shift 2
      ;;
    --mirror-repo)
      [[ $# -ge 2 ]] || die "--mirror-repo requires a directory path"
      MIRROR_REPO="$2"
      shift 2
      ;;
    --target-url)
      [[ $# -ge 2 ]] || die "--target-url requires a URL"
      TARGET_URL="$2"
      shift 2
      ;;
    --origin)
      [[ $# -ge 2 ]] || die "--origin requires a URL"
      ORIGIN_URL="$2"
      shift 2
      ;;
    --api-bin)
      [[ $# -ge 2 ]] || die "--api-bin requires a file path"
      SERVER_BIN="$2"
      shift 2
      ;;
    --tools-dir)
      [[ $# -ge 2 ]] || die "--tools-dir requires a directory path"
      TOOLS_DIR="$2"
      shift 2
      ;;
    --out-dir)
      [[ $# -ge 2 ]] || die "--out-dir requires a directory path"
      OUT_DIR="$2"
      shift 2
      ;;
    --fuzz-seconds)
      [[ $# -ge 2 ]] || die "--fuzz-seconds requires an integer"
      [[ "$2" =~ ^[0-9]+$ ]] || die "--fuzz-seconds must be a non-negative integer"
      FUZZ_SECONDS="$2"
      shift 2
      ;;
    --refresh-debian-cache)
      REFRESH_DEBIAN_CACHE=1
      shift
      ;;
    --include-rate-limit)
      INCLUDE_RATE_LIMIT=1
      shift
      ;;
    --check-tools)
      CHECK_TOOLS_ONLY=1
      shift
      ;;
    -h|--help)
      usage
      exit 0
      ;;
    *)
      die "unknown option: $1 (see --help)"
      ;;
  esac
done

normalize_path_options() {
  TOOLS_DIR="$(resolve_abs_path "$TOOLS_DIR")"
  if [[ -n "$OUT_DIR" ]]; then
    OUT_DIR="$(resolve_abs_path "$OUT_DIR")"
  fi
  if [[ -n "$MIRROR_REPO" ]]; then
    MIRROR_REPO="$(resolve_abs_path "$MIRROR_REPO")"
  fi
  if [[ -n "$SERVER_BIN" ]]; then
    SERVER_BIN="$(resolve_abs_path "$SERVER_BIN")"
  fi
}

# Enforce strict offline, telemetry-free, isolated-cache environment variables.
setup_isolated_env() {
  mkdir -p \
    "$TOOLS_DIR/cache/xdg-cache" \
    "$TOOLS_DIR/cache/xdg-config" \
    "$TOOLS_DIR/cache/xdg-data" \
    "$TOOLS_DIR/cache/osv-scanner" \
    "$TOOLS_DIR/cache/trivy" \
    "$TOOLS_DIR/cache/uv" \
    "$TOOLS_DIR/cache/corepack" \
    "$TOOLS_DIR/cache/java-prefs" \
    "$TOOLS_DIR/cache/pnpm-store" \
    "$TOOLS_DIR/cargo"

  export TOOLS_DIR
  export XDG_CACHE_HOME="$TOOLS_DIR/cache/xdg-cache"
  export XDG_CONFIG_HOME="$TOOLS_DIR/cache/xdg-config"
  export XDG_DATA_HOME="$TOOLS_DIR/cache/xdg-data"
  export OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY="$TOOLS_DIR/cache/osv-scanner"
  export SEMGREP_SETTINGS_FILE="$TOOLS_DIR/cache/semgrep-settings.yml"
  export UV_CACHE_DIR="$TOOLS_DIR/cache/uv"
  export CARGO_HOME="$TOOLS_DIR/cargo"
  export TRIVY_CACHE_DIR="$TOOLS_DIR/cache/trivy"
  export TRIVY_DISABLE_TELEMETRY=true
  export SEMGREP_SEND_METRICS=off
  export SEMGREP_ENABLE_VERSION_CHECK=0
  export TRUFFLEHOG_NO_UPDATE=true
  export BC_SKIP_MAPPING=TRUE
  export CHECKOV_RUN_SCA_PACKAGE_SCAN_V2=FALSE
  export DISABLE_TELEMETRY=1
  export DO_NOT_TRACK=1
  export UV_NO_TELEMETRY=1
  export GIT_TERMINAL_PROMPT=0
  export COREPACK_HOME="$TOOLS_DIR/cache/corepack"
  export COREPACK_ENABLE_NETWORK=0
  export COREPACK_ENABLE_DOWNLOAD_PROMPT=0
  unset BC_API_KEY PRISMA_API_URL JAVA_TOOL_OPTIONS

  if [[ -d "$HOME/.cargo/bin" ]]; then
    export PATH="$HOME/.cargo/bin:$PATH"
  fi
}

find_zap_jar() {
  local jar
  for jar in "$TOOLS_DIR"/zap/zap-*.jar; do
    if [[ -f "$jar" ]]; then
      printf '%s\n' "$jar"
      return 0
    fi
  done
  return 1
}

find_cargo_deny_advisory_db() {
  local db
  for db in "$TOOLS_DIR"/cargo/advisory-dbs/advisory-db-*; do
    if [[ -d "$db/crates" ]]; then
      printf '%s\n' "$db"
      return 0
    fi
  done
  return 1
}

check_tool_file() {
  local label="$1"
  local path="$2"
  shift 2
  local raw="" ver=""
  if [[ -x "$path" ]] || [[ -f "$path" ]] || [[ -d "$path" ]]; then
    if [[ $# -gt 0 ]]; then
      if raw="$("$@" </dev/null 2>&1)"; then
        ver="$(printf '%s\n' "$raw" | grep -v '^Picked up JAVA_TOOL_OPTIONS:' | head -n 1 || true)"
        printf '  [OK]      %-26s %s (%s)\n' "$label" "$path" "$ver"
        return 0
      else
        ver="$(printf '%s\n' "$raw" | head -n 1 || true)"
        printf '  [FAILED]  %-26s %s (%s)\n' "$label" "$path" "$ver"
        return 1
      fi
    else
      printf '  [OK]      %-26s %s\n' "$label" "$path"
      return 0
    fi
  else
    printf '  [MISSING] %-26s %s\n' "$label" "$path"
    return 1
  fi
}

check_nonempty_file() {
  local label="$1"
  local path="$2"
  local detail="${3:-}"
  if [[ -s "$path" ]]; then
    if [[ -n "$detail" ]]; then
      printf '  [OK]      %-26s %s (%s)\n' "$label" "$path" "$detail"
    else
      printf '  [OK]      %-26s %s\n' "$label" "$path"
    fi
    return 0
  else
    printf '  [MISSING] %-26s %s\n' "$label" "$path"
    return 1
  fi
}

check_tools() {
  local missing=0
  local zap_jar=""
  zap_jar="$(find_zap_jar || true)"

  printf 'Checking isolated security scan toolchain under %s:\n' "$TOOLS_DIR"
  check_tool_file "cargo-audit" "$TOOLS_DIR/bin/cargo-audit" "$TOOLS_DIR/bin/cargo-audit" --version || missing=$((missing + 1))
  check_tool_file "cargo-deny" "$TOOLS_DIR/bin/cargo-deny" "$TOOLS_DIR/bin/cargo-deny" --version || missing=$((missing + 1))
  check_tool_file "RustSec advisory-db" "$TOOLS_DIR/advisory-db" git -C "$TOOLS_DIR/advisory-db" rev-parse --short HEAD || missing=$((missing + 1))
  check_tool_file "osv-scanner" "$TOOLS_DIR/bin/osv-scanner" "$TOOLS_DIR/bin/osv-scanner" --version || missing=$((missing + 1))
  check_tool_file "trivy" "$TOOLS_DIR/bin/trivy" "$TOOLS_DIR/bin/trivy" --version || missing=$((missing + 1))
  check_tool_file "semgrep" "$TOOLS_DIR/venvs/semgrep/bin/semgrep" "$TOOLS_DIR/venvs/semgrep/bin/semgrep" --version || missing=$((missing + 1))
  check_tool_file "semgrep-rules" "$TOOLS_DIR/rules/semgrep-rules" git -C "$TOOLS_DIR/rules/semgrep-rules" rev-parse --short HEAD || missing=$((missing + 1))
  check_tool_file "gitleaks" "$TOOLS_DIR/bin/gitleaks" "$TOOLS_DIR/bin/gitleaks" version || missing=$((missing + 1))
  check_tool_file "trufflehog" "$TOOLS_DIR/bin/trufflehog" "$TOOLS_DIR/bin/trufflehog" --version || missing=$((missing + 1))
  check_tool_file "hadolint" "$TOOLS_DIR/bin/hadolint" "$TOOLS_DIR/bin/hadolint" --version || missing=$((missing + 1))
  check_tool_file "checkov" "$TOOLS_DIR/venvs/checkov/bin/checkov" "$TOOLS_DIR/venvs/checkov/bin/checkov" --version || missing=$((missing + 1))
  if [[ -x "$TOOLS_DIR/bin/shellcheck" ]]; then
    local sc_raw="" sc_ver=""
    if sc_raw="$("$TOOLS_DIR/bin/shellcheck" --version </dev/null 2>&1)"; then
      sc_ver="$(printf '%s\n' "$sc_raw" | grep '^version:' | head -n 1 || true)"
      printf '  [OK]      %-26s %s (%s)\n' "shellcheck" "$TOOLS_DIR/bin/shellcheck" "$sc_ver"
    else
      sc_ver="$(printf '%s\n' "$sc_raw" | head -n 1 || true)"
      printf '  [FAILED]  %-26s %s (%s)\n' "shellcheck" "$TOOLS_DIR/bin/shellcheck" "$sc_ver"
      missing=$((missing + 1))
    fi
  else
    printf '  [MISSING] %-26s %s\n' "shellcheck" "$TOOLS_DIR/bin/shellcheck"
    missing=$((missing + 1))
  fi
  check_tool_file "Temurin JRE" "$TOOLS_DIR/jre/bin/java" \
    "$TOOLS_DIR/jre/bin/java" "-Djava.util.prefs.userRoot=$TOOLS_DIR/cache/java-prefs" -version || missing=$((missing + 1))
  if [[ -n "$zap_jar" ]]; then
    printf '  [OK]      %-26s %s\n' "OWASP ZAP jar" "$zap_jar"
  else
    printf '  [MISSING] %-26s %s\n' "OWASP ZAP jar" "$TOOLS_DIR/zap/zap-*.jar"
    missing=$((missing + 1))
  fi
  check_tool_file "cargo-fuzz" "$TOOLS_DIR/fuzz-cargo/bin/cargo-fuzz" \
    env RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" CARGO_HOME="$TOOLS_DIR/fuzz-cargo" "$TOOLS_DIR/fuzz-cargo/bin/cargo-fuzz" --version || missing=$((missing + 1))
  if command -v rustup >/dev/null 2>&1 && [[ -d "$TOOLS_DIR/fuzz-rustup" ]]; then
    local nightly_ver
    nightly_ver="$(RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" rustup run nightly rustc --version 2>&1 | head -n 1 || true)"
    if [[ "$nightly_ver" == rustc* ]]; then
      printf '  [OK]      %-26s %s (%s)\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup" "$nightly_ver"
    else
      printf '  [MISSING] %-26s %s\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup"
      missing=$((missing + 1))
    fi
  else
    printf '  [MISSING] %-26s %s\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup"
    missing=$((missing + 1))
  fi

  printf 'Checking populated offline vulnerability caches under %s:\n' "$TOOLS_DIR"
  local trivy_updated=""
  if [[ -f "$TOOLS_DIR/cache/trivy/db/metadata.json" ]]; then
    trivy_updated="$(python3 -c 'import json, sys; print(json.load(open(sys.argv[1])).get("UpdatedAt", ""))' "$TOOLS_DIR/cache/trivy/db/metadata.json" 2>/dev/null || true)"
  fi
  check_nonempty_file "Trivy vuln DB" "$TOOLS_DIR/cache/trivy/db/trivy.db" "$trivy_updated" || missing=$((missing + 1))
  check_nonempty_file "OSV crates.io DB" "$TOOLS_DIR/cache/osv-scanner/osv-scalibr/crates.io/all.zip" || missing=$((missing + 1))
  check_nonempty_file "OSV npm DB" "$TOOLS_DIR/cache/osv-scanner/osv-scalibr/npm/all.zip" || missing=$((missing + 1))
  local deny_db=""
  deny_db="$(find_cargo_deny_advisory_db || true)"
  if [[ -n "$deny_db" ]]; then
    printf '  [OK]      %-26s %s\n' "cargo-deny advisory DB" "$deny_db"
  else
    printf '  [MISSING] %-26s %s\n' "cargo-deny advisory DB" "$TOOLS_DIR/cargo/advisory-dbs/advisory-db-*"
    missing=$((missing + 1))
  fi

  local sys_tool sys_ver
  for sys_tool in cargo rustc python3 node pnpm git; do
    if command -v "$sys_tool" >/dev/null 2>&1; then
      if [[ "$sys_tool" == "pnpm" ]] && [[ -f "$REPO_ROOT/apps/web/package.json" ]]; then
        sys_ver="$( (cd "$REPO_ROOT/apps/web" && pnpm --version) </dev/null 2>&1 | head -n 1 || true)"
      else
        sys_ver="$("$sys_tool" --version </dev/null 2>&1 | head -n 1 || true)"
      fi
      printf '  [OK]      %-26s %s (%s)\n' "system $sys_tool" "$(command -v "$sys_tool")" "$sys_ver"
    else
      printf '  [MISSING] %-26s (not in PATH)\n' "system $sys_tool"
      missing=$((missing + 1))
    fi
  done

  printf 'Baseline configs in %s:\n' "$REPO_ROOT"
  local cfg
  for cfg in deny.toml .gitleaks.toml .semgrepignore .trivyignore .hadolint.yaml; do
    check_tool_file "$cfg" "$REPO_ROOT/$cfg" || missing=$((missing + 1))
  done

  if [[ "$missing" -gt 0 ]]; then
    die "$missing required tool(s), offline database(s), or config(s) missing or failed"
  fi
  log "All tools, offline databases, and baseline configs verified."
}

prepare_source_dir() {
  if [[ -z "$COMMIT_REF" ]]; then
    SRC_DIR="$REPO_ROOT"
    SCANNED_COMMIT="$(git -C "$REPO_ROOT" rev-parse HEAD 2>/dev/null || printf 'working-tree')"
    return 0
  fi

  local resolved
  resolved="$(git -C "$REPO_ROOT" rev-parse --verify "${COMMIT_REF}^{commit}")" || die "cannot resolve commit: $COMMIT_REF"
  SCANNED_COMMIT="$resolved"
  SRC_DIR="$(mktemp -d "${TMPDIR:-/tmp}/oc-sec-src.XXXXXX")"
  register_cleanup "$SRC_DIR"
  git -C "$REPO_ROOT" archive "$resolved" | tar -x -C "$SRC_DIR"
  log "Exported clean archive of $resolved to $SRC_DIR"
}

# ---------------------------------------------------------------------------
# Area 1 — Dependencies (Rust Cargo.lock & Web apps/web/pnpm-lock.yaml, offline)
# ---------------------------------------------------------------------------
run_area1() {
  local dir="$OUT_DIR/area1"
  mkdir -p "$dir"
  log "=== Area 1: Dependencies (strictly offline) ==="

  log "Area 1: cargo-audit (--no-fetch)"
  "$TOOLS_DIR/bin/cargo-audit" audit \
    --file "$SRC_DIR/Cargo.lock" \
    --db "$TOOLS_DIR/advisory-db" \
    --no-fetch \
    --json > "$dir/cargo-audit.json" || true
  "$TOOLS_DIR/bin/cargo-audit" audit \
    --file "$SRC_DIR/Cargo.lock" \
    --db "$TOOLS_DIR/advisory-db" \
    --no-fetch \
    > "$dir/cargo-audit.txt" 2>&1 || true

  log "Area 1: cargo-deny (--offline, global flags before check)"
  "$TOOLS_DIR/bin/cargo-deny" \
    --format json \
    --offline \
    --manifest-path "$SRC_DIR/Cargo.toml" \
    --config "$REPO_ROOT/deny.toml" \
    --locked \
    check advisories bans licenses sources \
    > "$dir/cargo-deny.stdout" 2> "$dir/cargo-deny.jsonl" || true
  "$TOOLS_DIR/bin/cargo-deny" \
    --offline \
    --manifest-path "$SRC_DIR/Cargo.toml" \
    --config "$REPO_ROOT/deny.toml" \
    --locked \
    check advisories bans licenses sources \
    > "$dir/cargo-deny.txt" 2>&1 || true

  log "Area 1: osv-scanner (--offline, Cargo.lock + apps/web/pnpm-lock.yaml)"
  "$TOOLS_DIR/bin/osv-scanner" scan source \
    --offline \
    -L "$SRC_DIR/Cargo.lock" \
    -L "$SRC_DIR/apps/web/pnpm-lock.yaml" \
    --format json \
    --output-file "$dir/osv-scanner.json" || true

  log "Area 1: trivy fs (prod default + --include-dev-deps, --skip-db-update)"
  local trivy_ignore_args=()
  if [[ -f "$REPO_ROOT/.trivyignore" ]]; then
    trivy_ignore_args=(--ignorefile "$REPO_ROOT/.trivyignore")
  fi
  "$TOOLS_DIR/bin/trivy" fs \
    --scanners vuln \
    --skip-db-update \
    --skip-version-check \
    "${trivy_ignore_args[@]}" \
    --format json \
    --output "$dir/trivy-fs-vuln.json" \
    "$SRC_DIR" || true
  "$TOOLS_DIR/bin/trivy" fs \
    --scanners vuln \
    --include-dev-deps \
    --skip-db-update \
    --skip-version-check \
    "${trivy_ignore_args[@]}" \
    --format json \
    --output "$dir/trivy-fs-vuln-with-dev.json" \
    "$SRC_DIR" || true

  log "Area 1: offline pnpm-lock.yaml supply-chain & deprecation audit (no online pnpm audit)"
  python3 "$HELPER_DIR/web_lockfile_audit.py" \
    "$SRC_DIR/apps/web/package.json" \
    "$SRC_DIR/apps/web/pnpm-lock.yaml" \
    "$dir/web-lockfile-audit.json"
  log "Area 1 complete -> $dir"
}

# ---------------------------------------------------------------------------
# Area 2 — Offline Static Analysis (Semgrep, Clippy dual pass, unsafe, tsc/AST)
# ---------------------------------------------------------------------------
run_area2() {
  local dir="$OUT_DIR/area2"
  mkdir -p "$dir"
  log "=== Area 2: Offline Static Analysis ==="

  log "Area 2: Semgrep (offline rules)"
  local semgrep_args=(
    --metrics=off
    --disable-version-check
    --config "$TOOLS_DIR/rules/semgrep-rules/rust"
    --config "$TOOLS_DIR/rules/semgrep-rules/typescript"
    --config "$TOOLS_DIR/rules/semgrep-rules/javascript"
    --config "$TOOLS_DIR/rules/semgrep-rules/dockerfile"
    --config "$TOOLS_DIR/rules/semgrep-rules/yaml"
    --config "$TOOLS_DIR/rules/semgrep-rules/bash"
  )
  if [[ -f "$REPO_ROOT/.semgrepignore" ]]; then
    local line
    while IFS= read -r line || [[ -n "$line" ]]; do
      line="${line%%#*}"
      line="${line#"${line%%[![:space:]]*}"}"
      line="${line%"${line##*[![:space:]]}"}"
      if [[ -n "$line" ]]; then
        semgrep_args+=(--exclude "${line%/}")
      fi
    done < "$REPO_ROOT/.semgrepignore"
  else
    semgrep_args+=(--exclude "target" --exclude "apps/web/dist" --exclude "apps/web/node_modules" --exclude "apps/web/src/generated")
  fi
  "$TOOLS_DIR/venvs/semgrep/bin/semgrep" scan \
    "${semgrep_args[@]}" \
    --json \
    --output "$dir/semgrep.json" \
    "$SRC_DIR" 2> "$dir/semgrep.stderr" || true

  log "Area 2: cargo clippy strict dual pass (--lib --bins and --all-targets, --offline)"
  local clippy_target
  clippy_target="$(mktemp -d "$TOOLS_DIR/target-clippy.XXXXXX")"
  register_cleanup "$clippy_target"

  local clippy_lints=(
    -W clippy::pedantic
    -W clippy::suspicious
    -W clippy::unwrap_used
    -W clippy::expect_used
    -W clippy::panic
    -W clippy::indexing_slicing
    -W clippy::cast_possible_truncation
    -W clippy::cast_sign_loss
    -W clippy::cast_possible_wrap
    -W clippy::as_conversions
    -W clippy::undocumented_unsafe_blocks
    -W clippy::mem_forget
    -W clippy::todo
    -W clippy::unimplemented
    -W clippy::dbg_macro
  )

  CARGO_TARGET_DIR="$clippy_target" cargo clippy \
    --manifest-path "$SRC_DIR/Cargo.toml" \
    --locked --offline --workspace --lib --bins --message-format=json \
    -- "${clippy_lints[@]}" \
    > "$dir/clippy-prod.jsonl" 2> "$dir/clippy-prod.stderr" || true

  CARGO_TARGET_DIR="$clippy_target" cargo clippy \
    --manifest-path "$SRC_DIR/Cargo.toml" \
    --locked --offline --workspace --all-targets --message-format=json \
    -- "${clippy_lints[@]}" \
    > "$dir/clippy-all-targets.jsonl" 2> "$dir/clippy-all-targets.stderr" || true

  # Reclaim multi-GB clippy target directory immediately after saving reports.
  rm -rf "$clippy_target"

  python3 - "$dir/clippy-prod.jsonl" "$dir/clippy-all-targets.jsonl" "$dir/clippy-summary.json" <<'PY'
import collections
import json
import sys

def summarize(path):
    seen = set()
    counts = collections.Counter()
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            if not line.startswith("{"):
                continue
            try:
                msg = json.loads(line)
            except json.JSONDecodeError:
                continue
            if msg.get("reason") != "compiler-message":
                continue
            inner = msg.get("message") or {}
            code = (inner.get("code") or {}).get("code")
            if not code:
                continue
            spans = inner.get("spans") or []
            primary = next((s for s in spans if s.get("is_primary")), spans[0] if spans else {})
            key = (code, primary.get("file_name"), primary.get("line_start"), primary.get("column_start"))
            if key not in seen:
                seen.add(key)
                counts[code] += 1
    return {"unique_total": len(seen), "by_lint": dict(counts.most_common())}

prod = summarize(sys.argv[1])
all_t = summarize(sys.argv[2])
with open(sys.argv[3], "w", encoding="utf-8") as fh:
    json.dump({"prod": prod, "all_targets": all_t}, fh, indent=2)
PY

  log "Area 2: Exhaustive Rust unsafe audit"
  python3 "$HELPER_DIR/rust_unsafe_audit.py" "$SRC_DIR/apps/api" "$dir/unsafe-audit.json"

  log "Area 2: Web baseline tsc/eslint + strict tsc overlay + TypeScript AST audit"
  local cached_web_dir="$TOOLS_DIR/web-check"
  local temp_web=""
  local web_dir=""
  temp_web="$(mktemp -d "$TOOLS_DIR/web-check-run.XXXXXX")"
  register_cleanup "$temp_web"
  tar -C "$SRC_DIR/apps/web" --exclude='./node_modules' -cf - . | tar -C "$temp_web" -xf -
  rm -rf "$temp_web/node_modules"
  if [[ -d "$cached_web_dir/node_modules" ]] && cmp -s "$SRC_DIR/apps/web/pnpm-lock.yaml" "$cached_web_dir/pnpm-lock.yaml"; then
    ln -s "$cached_web_dir/node_modules" "$temp_web/node_modules"
  else
    pnpm --dir "$temp_web" install --frozen-lockfile --ignore-scripts --offline --store-dir "$TOOLS_DIR/cache/pnpm-store" \
      > "$dir/pnpm-install.log" 2>&1 || warn "offline pnpm install failed; check $dir/pnpm-install.log"
  fi
  web_dir="$temp_web"

  if [[ -x "$web_dir/node_modules/.bin/tsc" ]]; then
    (cd "$web_dir" && ./node_modules/.bin/tsc --noEmit) > "$dir/tsc-baseline.txt" 2>&1 || true
    (cd "$web_dir" && ./node_modules/.bin/eslint .) > "$dir/eslint-baseline.txt" 2>&1 || true

    local strict_cfg="$web_dir/tsconfig.strict-audit.json"
    cat > "$strict_cfg" <<'EOF'
{
  "extends": "./tsconfig.json",
  "compilerOptions": {
    "strict": true,
    "noUncheckedIndexedAccess": true,
    "exactOptionalPropertyTypes": true,
    "noImplicitOverride": true,
    "noPropertyAccessFromIndexSignature": true,
    "noFallthroughCasesInSwitch": true,
    "noImplicitReturns": true,
    "allowUnreachableCode": false,
    "allowUnusedLabels": false
  }
}
EOF
    cp "$strict_cfg" "$dir/tsconfig.strict-audit.json"
    (cd "$web_dir" && ./node_modules/.bin/tsc -p ./tsconfig.strict-audit.json --noEmit) > "$dir/tsc-strict.txt" 2>&1 || true

    node "$HELPER_DIR/ts_ast_audit.mjs" "$web_dir" "$dir/ts-ast-audit.json" || true
  else
    warn "TypeScript binary not found in $web_dir/node_modules/.bin/tsc; skipping web tsc/AST audit"
  fi
  log "Area 2 complete -> $dir"
}

# ---------------------------------------------------------------------------
# Area 3 — Secrets (Working Tree + Full Bare Mirror History, --no-verification)
# ---------------------------------------------------------------------------
run_area3() {
  local dir="$OUT_DIR/area3"
  mkdir -p "$dir"
  log "=== Area 3: Secrets (zero external verification) ==="

  local gitleaks_cfg_args=()
  if [[ -f "$REPO_ROOT/.gitleaks.toml" ]]; then
    gitleaks_cfg_args=(--config "$REPO_ROOT/.gitleaks.toml")
  fi

  log "Area 3: gitleaks dir"
  "$TOOLS_DIR/bin/gitleaks" dir "$SRC_DIR" \
    "${gitleaks_cfg_args[@]}" \
    --no-banner --redact \
    --report-format json \
    --report-path "$dir/gitleaks-tree.json" \
    2> "$dir/gitleaks-tree.stderr" || true

  log "Area 3: trufflehog filesystem (--no-verification --no-update)"
  "$TOOLS_DIR/bin/trufflehog" filesystem "$SRC_DIR" \
    --no-verification --no-update --json \
    > "$dir/trufflehog-tree.jsonl" 2> "$dir/trufflehog-tree.stderr" || true

  local mirror="${MIRROR_REPO:-$TOOLS_DIR/mirror.git}"
  if [[ -d "$mirror" ]]; then
    log "Area 3: gitleaks git --log-opts=\"--all\" on $mirror"
    "$TOOLS_DIR/bin/gitleaks" git "$mirror" \
      --log-opts="--all" \
      "${gitleaks_cfg_args[@]}" \
      --no-banner --redact \
      --report-format json \
      --report-path "$dir/gitleaks-history.json" \
      2> "$dir/gitleaks-history.stderr" || true

    local mirror_uri
    mirror_uri="$(python3 -c 'import pathlib, sys; print(pathlib.Path(sys.argv[1]).resolve().as_uri())' "$mirror")"
    log "Area 3: trufflehog git --bare --no-verification --no-update on $mirror"
    "$TOOLS_DIR/bin/trufflehog" git "$mirror_uri" \
      --bare --no-verification --no-update --json \
      > "$dir/trufflehog-history.jsonl" 2> "$dir/trufflehog-history.stderr" || true
  else
    warn "Bare mirror not found at $mirror; skipped git history secret scan (pass --mirror-repo <path>)"
  fi
  log "Area 3 complete -> $dir"
}

# ---------------------------------------------------------------------------
# Area 4 — Container Images & Deployment Files (Docker-less + IaC + ShellCheck)
# ---------------------------------------------------------------------------
run_area4() {
  local dir="$OUT_DIR/area4"
  mkdir -p "$dir"
  log "=== Area 4: Container Images & Deployment Files ==="

  local trivy_ignore_args=()
  if [[ -f "$REPO_ROOT/.trivyignore" ]]; then
    trivy_ignore_args=(--ignorefile "$REPO_ROOT/.trivyignore")
  fi

  log "Area 4: scanning digest-pinned OCI images from Dockerfile, compose.yaml, compose.https.yaml"
  local images=()
  mapfile -t images < <(python3 - "$SRC_DIR" <<'PY'
import os, re, sys
root = sys.argv[1]
pat = re.compile(r"(?:FROM|image:)\s+([a-z0-9._/-]+:[a-zA-Z0-9._-]+@sha256:[0-9a-f]{64})")
seen = []
for rel in ("Dockerfile", "compose.yaml", "compose.https.yaml"):
    p = os.path.join(root, rel)
    if not os.path.isfile(p):
        continue
    with open(p, "r", encoding="utf-8") as fh:
        for m in pat.finditer(fh.read()):
            img = m.group(1)
            if img not in seen:
                seen.append(img)
for img in seen:
    print(img)
PY
  )

  local img safe_name platform_args
  for img in "${images[@]}"; do
    safe_name="${img%%@*}"
    safe_name="${safe_name//\//_}"
    safe_name="${safe_name//:/_}"
    platform_args=()
    if [[ "$img" == debian:bookworm-slim@* ]]; then
      platform_args=(--platform linux/amd64)
      log "Area 4: trivy image --image-src remote --platform linux/amd64 $img (un-upgraded linux/amd64 base image only; upgraded runtime OS packages are scanned in trivy-bookworm-runtime-rootfs.json)"
    else
      log "Area 4: trivy image --image-src remote $img"
    fi
    "$TOOLS_DIR/bin/trivy" image \
      --image-src remote \
      "${platform_args[@]}" \
      --scanners vuln \
      --list-all-pkgs \
      --skip-db-update \
      --skip-version-check \
      "${trivy_ignore_args[@]}" \
      --format json \
      --output "$dir/trivy-image-${safe_name}.json" \
      "$img" || true
  done

  log "Area 4: Debian Bookworm (linux/amd64) upgraded runtime rootfs check (base + apt-get upgrade + ca-certificates)"
  local overlay_dir="$dir/bookworm-overlay"
  rm -rf "$overlay_dir" "$dir/trivy-bookworm-runtime-rootfs.json"
  local bookworm_args=("$overlay_dir" "$TOOLS_DIR/cache/debian-bookworm" "--base-report" "$dir/trivy-image-debian_bookworm-slim.json")
  if [[ "$REFRESH_DEBIAN_CACHE" -eq 1 ]]; then
    bookworm_args+=(--refresh)
  fi
  if python3 "$HELPER_DIR/bookworm_overlay.py" "${bookworm_args[@]}"; then
    if [[ -f "$overlay_dir/var/lib/dpkg/status" ]]; then
      "$TOOLS_DIR/bin/trivy" rootfs \
        --scanners vuln \
        --list-all-pkgs \
        --skip-db-update \
        --skip-version-check \
        "${trivy_ignore_args[@]}" \
        --format json \
        --output "$dir/trivy-bookworm-runtime-rootfs.json" \
        "$overlay_dir" || true
    fi
  else
    warn "Bookworm upgraded runtime rootfs check skipped (base image report or Debian package index unavailable)"
  fi

  log "Area 4: trivy config (--skip-check-update --skip-version-check)"
  "$TOOLS_DIR/bin/trivy" config \
    --skip-check-update \
    --skip-version-check \
    --include-non-failures \
    "${trivy_ignore_args[@]}" \
    --format json \
    --output "$dir/trivy-config.json" \
    "$SRC_DIR" || true

  log "Area 4: hadolint"
  local hadolint_args=()
  if [[ -f "$REPO_ROOT/.hadolint.yaml" ]]; then
    hadolint_args=(--config "$REPO_ROOT/.hadolint.yaml")
  fi
  "$TOOLS_DIR/bin/hadolint" "${hadolint_args[@]}" --format json "$SRC_DIR/Dockerfile" \
    > "$dir/hadolint.json" || true
  "$TOOLS_DIR/bin/hadolint" "${hadolint_args[@]}" "$SRC_DIR/Dockerfile" \
    > "$dir/hadolint.txt" 2>&1 || true

  log "Area 4: checkov (Dockerfile + Compose files + CloudFormation, offline/no-upload)"
  local checkov_files=(-f "$SRC_DIR/Dockerfile")
  local f
  for f in "$SRC_DIR"/compose*.yaml "$SRC_DIR"/deploy/compose/*.yaml; do
    if [[ -f "$f" ]]; then
      checkov_files+=(-f "$f")
    fi
  done
  if [[ -f "$SRC_DIR/deploy/aws/open-compliance-read-only-role.yaml" ]]; then
    checkov_files+=(-f "$SRC_DIR/deploy/aws/open-compliance-read-only-role.yaml")
  fi
  mkdir -p "$dir/checkov"
  "$TOOLS_DIR/venvs/checkov/bin/checkov" \
    "${checkov_files[@]}" \
    --framework dockerfile cloudformation yaml secrets \
    --skip-download \
    --skip-results-upload \
    --quiet \
    -o json \
    --output-file-path "$dir/checkov" || true

  log "Area 4: shellcheck on deploy/*/*.sh"
  local deploy_scripts=()
  for f in "$SRC_DIR"/deploy/*/*.sh; do
    if [[ -f "$f" ]]; then
      deploy_scripts+=("$f")
    fi
  done
  if [[ "${#deploy_scripts[@]}" -gt 0 ]]; then
    "$TOOLS_DIR/bin/shellcheck" -f json1 "${deploy_scripts[@]}" > "$dir/shellcheck-deploy.json" || true
    "$TOOLS_DIR/bin/shellcheck" "${deploy_scripts[@]}" > "$dir/shellcheck-deploy.txt" 2>&1 || true
  fi
  log "Area 4 complete -> $dir"
}

# ---------------------------------------------------------------------------
# Area 5 — Running Instance Dynamic Security Scan (Python + OWASP ZAP)
# ---------------------------------------------------------------------------
run_area5() {
  [[ -n "$TARGET_URL" ]] || die "Area 5 requires --target-url <http://127.0.0.1:PORT>"
  [[ "$TARGET_URL" == http://* ]] || die "Area 5 supports loopback http:// targets only (got: $TARGET_URL)"
  local origin="${ORIGIN_URL:-$TARGET_URL}"
  local dir="$OUT_DIR/area5"
  mkdir -p "$dir/zap"
  chmod 700 "$dir/zap"
  log "=== Area 5: Running Instance Dynamic Scan ($TARGET_URL, origin=$origin) ==="

  log "Area 5 Suite A: Python OpenAPI/Auth/RBAC/Isolation/Upload/Headers/CSRF/CORS verifier"
  OC_SCAN_TARGET_URL="$TARGET_URL" \
  OC_SCAN_ORIGIN="$origin" \
  OC_SCAN_OPENAPI="$SRC_DIR/apps/web/openapi.json" \
  OC_SCAN_OUT_FILE="$dir/dynamic-check.json" \
  OC_SCAN_SERVER_BIN="$SERVER_BIN" \
  OC_SCAN_INCLUDE_RATE_LIMIT="$INCLUDE_RATE_LIMIT" \
  python3 "$HELPER_DIR/dynamic_check.py"

  log "Area 5 Suite B: launching headless OWASP ZAP (-silent, -dir, 0700 zap-home, umask 077)"
  local zap_jar
  zap_jar="$(find_zap_jar)" || die "OWASP ZAP jar not found under $TOOLS_DIR/zap/"
  [[ -x "$TOOLS_DIR/jre/bin/java" ]] || die "JRE binary not found at $TOOLS_DIR/jre/bin/java"

  local zap_tmp
  zap_tmp="$(mktemp -d "$TOOLS_DIR/zap-run.XXXXXX")"
  chmod 700 "$zap_tmp"
  register_cleanup "$zap_tmp"

  ZAP_PORT="$(python3 - <<'PY'
import socket
s = socket.socket()
s.bind(("127.0.0.1", 0))
print(s.getsockname()[1])
s.close()
PY
  )"
  ZAP_API_KEY_FILE="$zap_tmp/zap-api.conf"
  (
    umask 077
    python3 - "$ZAP_API_KEY_FILE" <<'PY'
import secrets, sys
with open(sys.argv[1], "w", encoding="utf-8") as fh:
    fh.write(f"api.key={secrets.token_hex(24)}\n")
PY
  )

  mkdir -p "$TOOLS_DIR/zap-home"
  chmod 700 "$TOOLS_DIR/zap-home"
  chmod -R go-rwx "$TOOLS_DIR/zap-home"
  ZAP_HOME_USED=1
  (
    umask 077
    : > "$dir/zap/zap-stdout.log"
  )
  (
    umask 077
    exec "$TOOLS_DIR/jre/bin/java" \
      "-Djava.util.prefs.userRoot=$TOOLS_DIR/cache/java-prefs" \
      -XX:ActiveProcessorCount=8 -Xmx4g \
      -jar "$zap_jar" \
      -daemon \
      -host 127.0.0.1 \
      -port "$ZAP_PORT" \
      -dir "$TOOLS_DIR/zap-home" \
      -silent \
      -configfile "$ZAP_API_KEY_FILE" \
      -config start.checkForUpdates=false \
      -config start.checkAddonUpdates=false \
      -config start.installAddonUpdates=false \
      -config start.installScannerRules=false \
      -config start.reportReleaseAddons=false \
      -config start.reportAlphaAddons=false \
      -config start.reportBetaAddons=false \
      -config telemetry.enabled=false
  ) > "$dir/zap/zap-stdout.log" 2>&1 &
  ZAP_PID="$!"

  OC_ZAP_PORT="$ZAP_PORT" \
  OC_ZAP_KEY_FILE="$ZAP_API_KEY_FILE" \
  OC_ZAP_TARGET="$TARGET_URL" \
  OC_ZAP_ORIGIN="$origin" \
  OC_ZAP_OPENAPI="$SRC_DIR/apps/web/openapi.json" \
  OC_ZAP_OUT_DIR="$dir/zap" \
  OC_ZAP_TMP_DIR="$zap_tmp" \
  python3 "$HELPER_DIR/zap_scan.py"

  shutdown_zap_if_running
  cleanup_zap_session_data
  rm -rf "$zap_tmp"
  log "Area 5 complete -> $dir"
}

# ---------------------------------------------------------------------------
# Area 6 — Parser Fuzzing (Isolated cargo-fuzz nightly + ASan, public targets)
# ---------------------------------------------------------------------------
run_area6() {
  local dir="$OUT_DIR/area6"
  mkdir -p "$dir/logs" "$dir/artifacts"
  log "=== Area 6: Parser Fuzzing (isolated fuzz-rustup/fuzz-cargo, ${FUZZ_SECONDS}s/target) ==="

  local fuzz_dir="$TOOLS_DIR/fuzz-run"
  local fuzz_work
  fuzz_work="$(mktemp -d "$TOOLS_DIR/fuzz-work.XXXXXX")"
  register_cleanup "$fuzz_work"
  mkdir -p "$fuzz_work/fuzz_targets" "$fuzz_dir/corpus"

  python3 - "$HELPER_DIR/fuzz/Cargo.toml.in" "$fuzz_work/Cargo.toml" "$SRC_DIR" <<'PY'
import sys
tmpl_path, out_path, src_dir = sys.argv[1:4]
with open(tmpl_path, "r", encoding="utf-8") as fh:
    content = fh.read()
escaped = src_dir.replace("\\", "\\\\").replace('"', '\\"')
with open(out_path, "w", encoding="utf-8") as fh:
    fh.write(content.replace("@SRC_DIR@", escaped))
PY
  cp "$HELPER_DIR/fuzz/fuzz_targets/"*.rs "$fuzz_work/fuzz_targets/"
  if [[ -f "$fuzz_dir/Cargo.lock" ]]; then
    cp "$fuzz_dir/Cargo.lock" "$fuzz_work/Cargo.lock"
  fi

  local fuzz_triple
  fuzz_triple="$(
    RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
    CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
    PATH="$TOOLS_DIR/fuzz-cargo/bin:$HOME/.cargo/bin:$PATH" \
      rustup run nightly rustc -vV | awk '/^host:/ { print $2 }'
  )"
  [[ -n "$fuzz_triple" ]] || die "failed to determine nightly rustc host target triple"

  log "Area 6: sequential cargo +nightly --offline fuzz build (target=$fuzz_triple)"
  (
    cd "$fuzz_work"
    CARGO_NET_OFFLINE=true \
    RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
    CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
    PATH="$TOOLS_DIR/fuzz-cargo/bin:$HOME/.cargo/bin:$PATH" \
      cargo +nightly --offline fuzz build --fuzz-dir "$fuzz_work"
  ) > "$dir/logs/build.log" 2>&1

  local targets=(prowler_json uploaded_evidence csv_redaction csv_change_records_public migration_archives)
  FUZZ_PIDS=()
  local t bin
  for t in "${targets[@]}"; do
    mkdir -p "$fuzz_dir/corpus/$t"
    bin="$fuzz_work/target/$fuzz_triple/release/$t"
    [[ -x "$bin" ]] || die "expected compiled fuzz binary missing: $bin"
    log "Area 6: launching $t (${FUZZ_SECONDS}s, max_len=65536, rss=2048 MiB)"
    "$bin" \
      "$fuzz_dir/corpus/$t" \
      -artifact_prefix="$dir/artifacts/${t}-" \
      -max_total_time="$FUZZ_SECONDS" \
      -max_len=65536 \
      -rss_limit_mb=2048 \
      -timeout=10 \
      -print_final_stats=1 \
      > "$dir/logs/${t}.log" 2>&1 &
    FUZZ_PIDS+=("$!")
  done

  local pid
  for pid in "${FUZZ_PIDS[@]}"; do
    wait "$pid" || true
  done
  FUZZ_PIDS=()

  # Always reclaim 10+ GiB fuzz target artifacts and per-run scratch harness immediately after writing logs.
  rm -rf "$fuzz_work"
  log "Area 6 complete (scratch harness reclaimed) -> $dir"
}

main() {
  normalize_path_options
  setup_isolated_env

  if [[ "$CHECK_TOOLS_ONLY" -eq 1 ]]; then
    check_tools
    exit 0
  fi

  if [[ "$RUN_ALL" -eq 1 ]]; then
    AREAS=(1 2 3 4 6)
    if [[ -n "$TARGET_URL" ]]; then
      AREAS=(1 2 3 4 5 6)
    fi
  fi

  if [[ "${#AREAS[@]}" -eq 0 ]]; then
    usage
    die "specify --all, one or more --area <1..6>, or --check-tools"
  fi

  if [[ -z "$OUT_DIR" ]]; then
    OUT_DIR="$TOOLS_DIR/reports/run-$(date -u +%Y%m%dT%H%M%SZ)"
  fi
  mkdir -p "$OUT_DIR"

  prepare_source_dir
  log "Scanning source=$SRC_DIR (commit=$SCANNED_COMMIT) -> out=$OUT_DIR"

  local area
  for area in "${AREAS[@]}"; do
    case "$area" in
      1) run_area1 ;;
      2) run_area2 ;;
      3) run_area3 ;;
      4) run_area4 ;;
      5) run_area5 ;;
      6) run_area6 ;;
    esac
  done

  log "All requested scan areas finished. Reports written under $OUT_DIR"
}

main "$@"
