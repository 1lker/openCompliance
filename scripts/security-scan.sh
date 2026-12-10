#!/usr/bin/env bash
# Repeatable offline, telemetry-free security scan runner for Open Compliance.
# Covers all six audit areas:
#   Area 1: Dependencies (Rust Cargo.lock + Web apps/web/pnpm-lock.yaml, strictly offline)
#   Area 2: Static code analysis (Semgrep offline, Clippy strict dual pass, Rust unsafe audit, strict tsc + TS AST)
#   Area 3: Secrets (Gitleaks + TruffleHog --no-verification on working tree and full bare mirror history)
#   Area 4: Container images & deployment IaC (Trivy remote OCI + Bookworm overlay + config, Hadolint, Checkov, ShellCheck)
#   Area 5: Running instance dynamic scan (inline Python OpenAPI/RBAC/isolation/upload/header/CSRF/CORS verifier + headless OWASP ZAP)
#   Area 6: Parser fuzzing (isolated cargo-fuzz nightly + ASan against public parser entrypoints)
#
# See scripts/security-scan.md for prerequisites, tool versions, and report guide.

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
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
CHECK_TOOLS_ONLY=0
RUN_ALL=0
AREAS=()

CLEANUP_PATHS=()
ZAP_PID=""
ZAP_PORT=""
ZAP_API_KEY_FILE=""

usage() {
  cat <<'EOF'
Usage: scripts/security-scan.sh [OPTIONS]

Run repeatable offline, zero-telemetry security scans for Open Compliance.

Selection (at least one required unless --check-tools is passed):
  --all                     Run areas 1, 2, 3, 4, 6 (and area 5 if --target-url is given)
  --area <1|2|3|4|5|6>      Run a specific scan area (may be repeated)
  --check-tools             Verify installed scanners, databases, and versions without scanning

Options:
  --commit <sha>            Export a clean git archive of <sha> from this repo to scan
  --mirror-repo <path>      Bare git mirror repo for Area 3 history scans
                            (default: <tools-dir>/mirror.git)
  --target-url <url>        Loopback base URL of running preview instance for Area 5
                            (e.g. http://127.0.0.1:6404)
  --origin <url>            Expected APP_ORIGIN header for Area 5 (default: --target-url)
  --api-bin <path>          Optional compiled open-compliance-api binary for Area 5
                            cross-workspace issue-access check (requires DATABASE_URL env var)
  --tools-dir <dir>         Isolated user-level tool/cache directory
                            (default: $SECURITY_SCAN_TOOLS_DIR or $HOME/work/security-scan)
  --out-dir <dir>           Output report directory
                            (default: <tools-dir>/reports/run-<UTC-timestamp>)
  --fuzz-seconds <sec>      Per-target fuzzing duration for Area 6 (default: 120)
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

register_cleanup() {
  CLEANUP_PATHS+=("$1")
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

cleanup_on_exit() {
  shutdown_zap_if_running
  local p
  for p in "${CLEANUP_PATHS[@]}"; do
    if [[ -n "$p" ]] && [[ -e "$p" ]]; then
      rm -rf "$p"
    fi
  done
}

trap cleanup_on_exit EXIT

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
  export JAVA_TOOL_OPTIONS="-Djava.util.prefs.userRoot=$TOOLS_DIR/cache/java-prefs"
  unset BC_API_KEY PRISMA_API_URL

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

check_tool_file() {
  local label="$1"
  local path="$2"
  shift 2
  local ver=""
  if [[ -x "$path" ]] || [[ -f "$path" ]] || [[ -d "$path" ]]; then
    if [[ $# -gt 0 ]]; then
      ver="$("$@" </dev/null 2>&1 | grep -v '^Picked up JAVA_TOOL_OPTIONS:' | head -n 1 || true)"
      printf '  [OK]      %-24s %s (%s)\n' "$label" "$path" "$ver"
    else
      printf '  [OK]      %-24s %s\n' "$label" "$path"
    fi
    return 0
  else
    printf '  [MISSING] %-24s %s\n' "$label" "$path"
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
    local sc_ver
    sc_ver="$("$TOOLS_DIR/bin/shellcheck" --version 2>&1 | grep '^version:' || true)"
    printf '  [OK]      %-24s %s (%s)\n' "shellcheck" "$TOOLS_DIR/bin/shellcheck" "$sc_ver"
  else
    printf '  [MISSING] %-24s %s\n' "shellcheck" "$TOOLS_DIR/bin/shellcheck"
    missing=$((missing + 1))
  fi
  check_tool_file "Temurin JRE" "$TOOLS_DIR/jre/bin/java" "$TOOLS_DIR/jre/bin/java" -version || missing=$((missing + 1))
  if [[ -n "$zap_jar" ]]; then
    printf '  [OK]      %-24s %s\n' "OWASP ZAP jar" "$zap_jar"
  else
    printf '  [MISSING] %-24s %s\n' "OWASP ZAP jar" "$TOOLS_DIR/zap/zap-*.jar"
    missing=$((missing + 1))
  fi
  check_tool_file "cargo-fuzz" "$TOOLS_DIR/fuzz-cargo/bin/cargo-fuzz" env RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" CARGO_HOME="$TOOLS_DIR/fuzz-cargo" "$TOOLS_DIR/fuzz-cargo/bin/cargo-fuzz" --version || missing=$((missing + 1))
  if command -v rustup >/dev/null 2>&1 && [[ -d "$TOOLS_DIR/fuzz-rustup" ]]; then
    local nightly_ver
    nightly_ver="$(RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" rustup run nightly rustc --version 2>&1 | head -n 1 || true)"
    if [[ "$nightly_ver" == rustc* ]]; then
      printf '  [OK]      %-24s %s (%s)\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup" "$nightly_ver"
    else
      printf '  [MISSING] %-24s %s\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup"
      missing=$((missing + 1))
    fi
  else
    printf '  [MISSING] %-24s %s\n' "fuzz nightly rustc" "$TOOLS_DIR/fuzz-rustup"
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
      printf '  [OK]      %-24s %s (%s)\n' "system $sys_tool" "$(command -v "$sys_tool")" "$sys_ver"
    else
      printf '  [MISSING] %-24s (not in PATH)\n' "system $sys_tool"
      missing=$((missing + 1))
    fi
  done

  printf 'Baseline configs in %s:\n' "$REPO_ROOT"
  local cfg
  for cfg in deny.toml .gitleaks.toml .semgrepignore .trivyignore .hadolint.yaml; do
    check_tool_file "$cfg" "$REPO_ROOT/$cfg" || missing=$((missing + 1))
  done

  if [[ "$missing" -gt 0 ]]; then
    die "$missing required tool(s), database(s), or config(s) missing"
  fi
  log "All tools, databases, and baseline configs verified."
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
  python3 - "$SRC_DIR/apps/web/package.json" "$SRC_DIR/apps/web/pnpm-lock.yaml" "$dir/web-lockfile-audit.json" <<'PY'
import json
import re
import sys

pkg_path, lock_path, out_path = sys.argv[1:4]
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
        in_packages = (raw.strip() == "packages:")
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

report = {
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
with open(out_path, "w", encoding="utf-8") as fh:
    json.dump(report, fh, indent=2)
PY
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
  python3 - "$SRC_DIR/apps/api" "$dir/unsafe-audit.json" <<'PY'
import json
import os
import re
import sys

root, out_path = sys.argv[1:3]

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

pat = re.compile(r"\bunsafe\b")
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
        raw_lines = raw.splitlines()
        cleaned = strip_rust_comments_and_strings(raw)
        for lineno, line in enumerate(cleaned.splitlines(), 1):
            if pat.search(line):
                hits.append({
                    "file": f"apps/api/{rel}",
                    "line": lineno,
                    "source": raw_lines[lineno - 1].strip(),
                })

with open(out_path, "w", encoding="utf-8") as fh:
    json.dump({"rs_files_scanned": files_scanned, "unsafe_count": len(hits), "occurrences": hits}, fh, indent=2)
PY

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

    node - "$web_dir" "$dir/ts-ast-audit.json" <<'NODE' || true
const fs = require("fs");
const path = require("path");
const webDir = process.argv[2];
const outPath = process.argv[3];
const ts = require(path.join(webDir, "node_modules", "typescript"));

const srcRoot = path.join(webDir, "src");
const generatedDir = path.join(srcRoot, "generated");
const files = [];
function walk(d) {
  for (const ent of fs.readdirSync(d, { withFileTypes: true })) {
    const full = path.join(d, ent.name);
    if (full === generatedDir) continue;
    if (ent.isDirectory()) walk(full);
    else if (/\.(ts|tsx)$/.test(ent.name)) files.push(full);
  }
}
walk(srcRoot);

const stats = {
  files_scanned: files.length,
  any_keyword: [],
  as_any: [],
  double_cast: [],
  risky_as_cast: [],
  non_null_assertions: 0,
  dangerously_set_inner_html: [],
  inner_html: [],
  document_write: [],
  eval_or_function: [],
  window_open: [],
  javascript_url: [],
  post_message: [],
  web_storage: [],
};

const RISKY_PAT = /\b(json|parse|payload|raw|body|data|response|unknown|Record)\b/i;

for (const file of files) {
  const rel = path.relative(webDir, file);
  const text = fs.readFileSync(file, "utf8");
  const sf = ts.createSourceFile(file, text, ts.ScriptTarget.Latest, true);
  function loc(node) {
    const p = sf.getLineAndCharacterOfPosition(node.getStart(sf));
    return `${rel}:${p.line + 1}`;
  }
  function visit(node) {
    if (node.kind === ts.SyntaxKind.AnyKeyword) {
      stats.any_keyword.push(loc(node));
    } else if (ts.isAsExpression(node)) {
      const targetTxt = node.type.getText(sf);
      if (targetTxt === "any") {
        stats.as_any.push(loc(node));
      } else if (ts.isAsExpression(node.expression) && node.expression.type.getText(sf) === "unknown") {
        stats.double_cast.push(loc(node));
      } else if (targetTxt !== "const" && RISKY_PAT.test(node.expression.getText(sf))) {
        stats.risky_as_cast.push(loc(node));
      }
    } else if (ts.isNonNullExpression(node)) {
      stats.non_null_assertions += 1;
    } else if (ts.isJsxAttribute(node) && node.name.getText(sf) === "dangerouslySetInnerHTML") {
      stats.dangerously_set_inner_html.push(loc(node));
    } else if (ts.isPropertyAccessExpression(node)) {
      const prop = node.name.getText(sf);
      const expr = node.expression.getText(sf);
      if (prop === "innerHTML" || prop === "outerHTML") stats.inner_html.push(loc(node));
      else if (prop === "write" && expr.endsWith("document")) stats.document_write.push(loc(node));
      else if (prop === "open" && expr === "window") stats.window_open.push(loc(node));
      else if (prop === "postMessage") stats.post_message.push(loc(node));
      else if (expr === "localStorage" || expr === "sessionStorage" || expr === "window.localStorage" || expr === "window.sessionStorage") {
        stats.web_storage.push(`${loc(node)} (${expr}.${prop})`);
      }
    } else if (ts.isCallExpression(node)) {
      const callee = node.expression.getText(sf);
      if (callee === "eval" || callee === "Function") stats.eval_or_function.push(loc(node));
    } else if (ts.isNewExpression(node) && node.expression.getText(sf) === "Function") {
      stats.eval_or_function.push(loc(node));
    } else if (ts.isStringLiteral(node) && /^javascript:/i.test(node.text.trim())) {
      stats.javascript_url.push(loc(node));
    }
    ts.forEachChild(node, visit);
  }
  visit(sf);
}

fs.writeFileSync(outPath, JSON.stringify({
  files_scanned: stats.files_scanned,
  counts: {
    any_keyword: stats.any_keyword.length,
    as_any: stats.as_any.length,
    double_cast: stats.double_cast.length,
    risky_as_cast: stats.risky_as_cast.length,
    non_null_assertions: stats.non_null_assertions,
    dangerously_set_inner_html: stats.dangerously_set_inner_html.length,
    inner_html: stats.inner_html.length,
    document_write: stats.document_write.length,
    eval_or_function: stats.eval_or_function.length,
    window_open: stats.window_open.length,
    javascript_url: stats.javascript_url.length,
    post_message: stats.post_message.length,
    web_storage: stats.web_storage.length,
  },
  findings: stats,
}, null, 2));
NODE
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

    log "Area 3: trufflehog git --bare --no-verification --no-update on $mirror"
    "$TOOLS_DIR/bin/trufflehog" git "file://$mirror" \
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

  local img safe_name
  for img in "${images[@]}"; do
    safe_name="${img%%@*}"
    safe_name="${safe_name//\//_}"
    safe_name="${safe_name//:/_}"
    log "Area 4: trivy image --image-src remote $img"
    "$TOOLS_DIR/bin/trivy" image \
      --image-src remote \
      --scanners vuln \
      --list-all-pkgs \
      --skip-db-update \
      --skip-version-check \
      "${trivy_ignore_args[@]}" \
      --format json \
      --output "$dir/trivy-image-${safe_name}.json" \
      "$img" || true
  done

  log "Area 4: Debian Bookworm runtime apt overlay check (ca-certificates, openssl, libssl3)"
  local overlay_dir="$dir/bookworm-overlay"
  mkdir -p "$overlay_dir/etc" "$overlay_dir/var/lib/dpkg"
  python3 - "$overlay_dir" "$TOOLS_DIR/cache/debian-bookworm" <<'PY' || warn "Bookworm package index overlay skipped (network/cache unavailable)"
import json
import lzma
import os
import sys
import urllib.request

overlay_dir, cache_dir = sys.argv[1:3]
os.makedirs(cache_dir, exist_ok=True)
sources = [
    ("bookworm-security", "https://security.debian.org/debian-security/dists/bookworm-security/main/binary-amd64/Packages.xz"),
    ("bookworm-updates", "https://deb.debian.org/debian/dists/bookworm-updates/main/binary-amd64/Packages.xz"),
    ("bookworm-main", "https://deb.debian.org/debian/dists/bookworm/main/binary-amd64/Packages.xz"),
]
wanted = {"ca-certificates", "openssl", "libssl3"}
found = {}

for name, url in sources:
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
        if pkg in wanted and pkg not in found:
            lines = [
                line for line in stanza.splitlines()
                if line.startswith(("Package:", "Version:", "Architecture:", "Source:", "Maintainer:", "Section:", "Priority:"))
            ]
            lines.append("Status: install ok installed")
            found[pkg] = "\n".join(lines)

if len(found) == len(wanted):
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
    with open(os.path.join(overlay_dir, "etc", "debian_version"), "w", encoding="utf-8") as fh:
        fh.write(f"{debian_ver}\n")
    with open(os.path.join(overlay_dir, "etc", "os-release"), "w", encoding="utf-8") as fh:
        fh.write('PRETTY_NAME="Debian GNU/Linux 12 (bookworm)"\nID=debian\nVERSION_ID="12"\n')
    with open(os.path.join(overlay_dir, "var", "lib", "dpkg", "status"), "w", encoding="utf-8") as fh:
        fh.write("\n\n".join(found[k] for k in sorted(found)) + "\n")
else:
    raise RuntimeError(f"resolved only {sorted(found)} of {sorted(wanted)}")
PY

  if [[ -f "$overlay_dir/var/lib/dpkg/status" ]]; then
    "$TOOLS_DIR/bin/trivy" rootfs \
      --scanners vuln \
      --list-all-pkgs \
      --skip-db-update \
      --skip-version-check \
      "${trivy_ignore_args[@]}" \
      --format json \
      --output "$dir/trivy-bookworm-added-pkgs.json" \
      "$overlay_dir" || true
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

  log "Area 4: checkov (Dockerfile + compose*.yaml + CloudFormation, offline/no-upload)"
  local checkov_files=(-f "$SRC_DIR/Dockerfile")
  local f
  for f in "$SRC_DIR"/compose*.yaml; do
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
# Area 5 — Running Instance Dynamic Security Scan (Inline Python + OWASP ZAP)
# ---------------------------------------------------------------------------
run_area5() {
  [[ -n "$TARGET_URL" ]] || die "Area 5 requires --target-url <http://127.0.0.1:PORT>"
  local origin="${ORIGIN_URL:-$TARGET_URL}"
  local dir="$OUT_DIR/area5"
  mkdir -p "$dir/zap"
  log "=== Area 5: Running Instance Dynamic Scan ($TARGET_URL, origin=$origin) ==="

  log "Area 5 Suite A: inline Python OpenAPI/Auth/RBAC/Isolation/Upload/Headers/CSRF/CORS verifier"
  OC_SCAN_TARGET_URL="$TARGET_URL" \
  OC_SCAN_ORIGIN="$origin" \
  OC_SCAN_OPENAPI="$SRC_DIR/apps/web/openapi.json" \
  OC_SCAN_OUT_FILE="$dir/dynamic-check.json" \
  OC_SCAN_SERVER_BIN="$SERVER_BIN" \
  OC_SCAN_INCLUDE_RATE_LIMIT="$INCLUDE_RATE_LIMIT" \
  python3 - <<'PY'
import hashlib
import http.client
import json
import os
import re
import subprocess
import sys
import urllib.parse

TARGET_URL = os.environ["OC_SCAN_TARGET_URL"].rstrip("/")
ORIGIN = os.environ["OC_SCAN_ORIGIN"].rstrip("/")
OPENAPI_PATH = os.environ["OC_SCAN_OPENAPI"]
OUT_FILE = os.environ["OC_SCAN_OUT_FILE"]
SERVER_BIN = os.environ.get("OC_SCAN_SERVER_BIN", "")
INCLUDE_RATE_LIMIT = os.environ.get("OC_SCAN_INCLUDE_RATE_LIMIT", "0") == "1"

parsed_target = urllib.parse.urlparse(TARGET_URL)
if parsed_target.hostname not in ("127.0.0.1", "localhost", "::1"):
    raise SystemExit(f"Refusing to run Area 5 against non-loopback host: {parsed_target.hostname}")
HOST = parsed_target.hostname
PORT = parsed_target.port or (443 if parsed_target.scheme == "https" else 80)

REACH_ORDER = {"assigned_work": 1, "own_controls": 2, "workspace": 3}
PRESET_GRANTS = {
    "administrator": {
        "workspace_administration": "workspace",
        "test_settings": "workspace",
        "legal_hold": "workspace",
    },
    "compliance_manager": {
        "program_management": "workspace",
        "contribution": "workspace",
        "approval": "workspace",
        "test_settings": "workspace",
        "privacy": "workspace",
    },
    "control_owner": {"contribution": "own_controls"},
    "contributor": {"contribution": "assigned_work"},
    "approver": {"approval": "workspace"},
}

OAUTH_PRESENTING_ROUTES = {
    "/api/connectors/slack/complete",
    "/api/connectors/google-workspace/complete",
}

MINIMAL_PDF = b"%PDF-1.4\n1 0 obj<<>>endobj\ntrailer<<>>\n%%EOF\n"
MINIMAL_PNG = (
    b"\x89PNG\r\n\x1a\n\x00\x00\x00\rIHDR\x00\x00\x00\x01\x00\x00\x00\x01"
    b"\x08\x02\x00\x00\x00\x90wS\xde\x00\x00\x00\x0cIDATx\x9cc```\x00\x00"
    b"\x00\x04\x00\x01\xf6\x178U\x00\x00\x00\x00IEND\xaeB`\x82"
)


def raw_request(method, path, headers=None, body=None, timeout=15):
    conn = http.client.HTTPConnection(HOST, PORT, timeout=timeout)
    try:
        conn.putrequest(method.upper(), path, skip_accept_encoding=False)
        items = list(headers.items()) if isinstance(headers, dict) else list(headers or [])
        has_cl = any(k.lower() == "content-length" for k, _ in items)
        for k, v in items:
            conn.putheader(k, v)
        if body is not None:
            if isinstance(body, str):
                body = body.encode("utf-8")
            if not has_cl:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
        else:
            if method.upper() in ("POST", "PUT", "PATCH", "DELETE") and not has_cl:
                conn.putheader("Content-Length", "0")
            conn.endheaders()
        resp = conn.getresponse()
        return resp.status, resp.getheaders(), resp.read()
    finally:
        conn.close()


def headers_multi(header_list):
    out = {}
    for k, v in header_list:
        out.setdefault(k.lower(), []).append(v)
    return out


def extract_cookie(header_list):
    for k, v in header_list:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0].strip()
            if first.startswith(("oc_loopback_session=", "__Host-oc_session=")):
                name, val = first.split("=", 1)
                return name, val, v
    return None, None, None


def sign_in_example(member_id):
    body = json.dumps({"memberId": member_id}).encode("utf-8")
    st, rh, rb = raw_request(
        "POST",
        "/api/example/session",
        headers={"Content-Type": "application/json", "Origin": ORIGIN},
        body=body,
    )
    cname, cval, raw_hdr = extract_cookie(rh)
    return st, cname, cval, raw_hdr, rb


def role_admitted(cap_label, role, presets):
    if cap_label == "public":
        return True
    if not cap_label or cap_label.startswith("api_token:"):
        return False
    held = {}
    if role == "operator":
        for p in presets:
            for cap, reach in PRESET_GRANTS.get(p, {}).items():
                if cap not in held or REACH_ORDER[reach] > REACH_ORDER[held[cap]]:
                    held[cap] = reach

    def eval_term(term):
        term = term.strip()
        if term == "any_internal_member":
            return role == "operator"
        if term in ("reviewer", "tester", "participant"):
            return role == term
        if ":" in term and role == "operator":
            cap, req = term.split(":", 1)
            actual = held.get(cap)
            return actual is not None and REACH_ORDER[actual] >= REACH_ORDER[req]
        return False

    if " & " in cap_label:
        return all(eval_term(t) for t in cap_label.split(" & "))
    return any(eval_term(t) for t in cap_label.split(" | "))


def fill_path(path):
    def repl(match):
        name = match.group(1).lower()
        if name in ("version", "revision"):
            return "1"
        if any(tok in name for tok in ("slug", "code", "key", "provider")):
            return "nonexistent"
        return "00000000-0000-0000-0000-000000000000"
    return re.sub(r"\{([^}]+)\}", repl, path)


with open(OPENAPI_PATH, "r", encoding="utf-8") as fh:
    spec = json.load(fh)

operations = []
for path, methods in spec.get("paths", {}).items():
    for method, meta in methods.items():
        if method.lower() not in ("get", "post", "put", "patch", "delete"):
            continue
        operations.append((method.upper(), path, meta.get("x-required-capability", "")))

non_public_ops = [op for op in operations if op[2] != "public"]

results = {
    "target": TARGET_URL,
    "origin": ORIGIN,
    "openapi_operations_total": len(operations),
    "openapi_non_public_operations": len(non_public_ops),
}

# 5.1 Auth & Session Lifecycle
st_op, cookie_name, op_tok, op_cookie_hdr, _ = sign_in_example("example-operator")
if st_op != 204 or not op_tok:
    raise SystemExit(f"Failed to sign in as example-operator: HTTP {st_op}")

unauth_failures = []
unauth_checked = 0
for method, path, cap in non_public_ops:
    req_path = fill_path(path)
    hdrs = {"Origin": ORIGIN} if method in ("POST", "PUT", "PATCH", "DELETE") else {}
    for mode, cookie_hdr in (
        ("none", None),
        ("malformed", f"{cookie_name}=not-hex"),
        ("unknown64", f"{cookie_name}={'0' * 64}"),
    ):
        h = dict(hdrs)
        if cookie_hdr:
            h["Cookie"] = cookie_hdr
        st, _, _ = raw_request(method, req_path, headers=h)
        unauth_checked += 1
        ok = (st == 401) or (st == 303 and path in OAUTH_PRESENTING_ROUTES)
        if not ok:
            unauth_failures.append({"mode": mode, "method": method, "path": path, "status": st})

dup_cookie_failures = []
for path in ("/api/check-summaries", "/api/members", "/api/documents", "/api/session"):
    st, _, _ = raw_request(
        "GET",
        path,
        headers=[("Cookie", f"{cookie_name}={op_tok}"), ("Cookie", f"{cookie_name}={'a' * 64}")],
    )
    if st != 401:
        dup_cookie_failures.append({"path": path, "status": st})

token_route_failures = []
for method, path, cap in non_public_ops:
    if cap.startswith("api_token:"):
        hdrs = {"Cookie": f"{cookie_name}={op_tok}"}
        if method in ("POST", "PUT", "PATCH", "DELETE"):
            hdrs["Origin"] = ORIGIN
        st, _, _ = raw_request(method, fill_path(path), headers=hdrs)
        if st != 401:
            token_route_failures.append({"method": method, "path": path, "status": st})

st_sw, _, rev_tok, _, _ = sign_in_example("example-reviewer")
st_old_after_switch, _, _ = raw_request("GET", "/api/session", headers={"Cookie": f"{cookie_name}={op_tok}"})
st_signout, rh_signout, _ = raw_request(
    "DELETE",
    "/api/session",
    headers={"Cookie": f"{cookie_name}={rev_tok}", "Origin": ORIGIN},
)
st_after_signout, _, _ = raw_request("GET", "/api/session", headers={"Cookie": f"{cookie_name}={rev_tok}"})
st_metrics_unauth, _, _ = raw_request("GET", "/api/metrics")

results["5.1_auth_and_session"] = {
    "unauth_probes": unauth_checked,
    "unauth_failures": unauth_failures,
    "duplicate_cookie_failures": dup_cookie_failures,
    "token_route_session_failures": token_route_failures,
    "cookie_flags_ok": all(
        flag in (op_cookie_hdr or "")
        for flag in ("HttpOnly", "SameSite=Strict", "Path=/", "Max-Age=28800")
    ),
    "role_switch_revokes_old_token": st_sw == 204 and st_old_after_switch == 401,
    "signout_revokes_token": st_signout in (200, 204) and st_after_signout == 401,
    "metrics_disabled_404": st_metrics_unauth == 404,
}

# 5.2 RBAC across all 4 example roles + narrow presets
def probe_role_matrix(tok, role, presets):
    disallowed_checked = 0
    disallowed_failures = []
    allowed_get_200 = 0
    for method, path, cap in non_public_ops:
        admitted = role_admitted(cap, role, presets)
        if not admitted:
            hdrs = {"Cookie": f"{cookie_name}={tok}"}
            if method in ("POST", "PUT", "PATCH", "DELETE"):
                hdrs["Origin"] = ORIGIN
            st_p, _, _ = raw_request(method, fill_path(path), headers=hdrs)
            disallowed_checked += 1
            expected = {401} if cap.startswith("api_token:") else {403}
            if path in OAUTH_PRESENTING_ROUTES:
                expected.add(303)
            if st_p not in expected:
                disallowed_failures.append({"method": method, "path": path, "cap": cap, "status": st_p})
        elif method == "GET" and "{" not in path:
            st_g, _, _ = raw_request("GET", path, headers={"Cookie": f"{cookie_name}={tok}"})
            if st_g == 200:
                allowed_get_200 += 1
    return {
        "disallowed_checked": disallowed_checked,
        "disallowed_failures": disallowed_failures,
        "allowed_parameterless_get_200": allowed_get_200,
    }


rbac_summary = {"example_roles": {}, "narrow_presets": {}, "one_time_code_replay": []}
role_tokens = {}
for member_id, role, presets in (
    ("example-operator", "operator", ["administrator", "compliance_manager"]),
    ("example-reviewer", "reviewer", []),
    ("example-tester", "tester", []),
    ("example-participant", "participant", []),
):
    st, _, tok, _, _ = sign_in_example(member_id)
    role_tokens[member_id] = tok
    res = probe_role_matrix(tok, role, presets)
    res["signin_status"] = st
    rbac_summary["example_roles"][member_id] = res

# Re-authenticate as example-operator and provision 3 narrow-preset operators
_, _, op_tok, _, _ = sign_in_example("example-operator")
role_tokens["example-operator"] = op_tok
for preset_name in ("contributor", "approver", "control_owner"):
    new_id = f"sec-scan-{preset_name}"
    st_m, _, rb_m = raw_request(
        "POST",
        "/api/members",
        headers={
            "Cookie": f"{cookie_name}={op_tok}",
            "Origin": ORIGIN,
            "Content-Type": "application/json",
        },
        body=json.dumps({
            "workspaceId": "approval-example",
            "memberId": "example-operator",
            "newMemberId": new_id,
            "displayName": f"Scan {preset_name}",
            "role": "operator",
            "presets": [preset_name],
            "requestId": f"req-{new_id}",
        }).encode("utf-8"),
    )
    jb_m = json.loads(rb_m) if st_m in (200, 201) else {}
    ac = jb_m.get("accessCode")
    code = ac.get("code") if isinstance(ac, dict) else (ac or jb_m.get("code"))
    if st_m in (200, 201) and code:
        st_in, rh_in, _ = raw_request(
            "POST",
            "/api/session",
            headers={"Content-Type": "application/json", "Origin": ORIGIN},
            body=json.dumps({"code": code}).encode("utf-8"),
        )
        _, p_tok, _ = extract_cookie(rh_in)
        st_rep, _, _ = raw_request(
            "POST",
            "/api/session",
            headers={"Content-Type": "application/json", "Origin": ORIGIN},
            body=json.dumps({"code": code}).encode("utf-8"),
        )
        rbac_summary["one_time_code_replay"].append(
            {"member_id": new_id, "first_status": st_in, "replay_status": st_rep, "ok": st_in == 204 and st_rep == 401}
        )
        if st_in == 204 and p_tok:
            rbac_summary["narrow_presets"][preset_name] = probe_role_matrix(p_tok, "operator", [preset_name])
            raw_request("DELETE", "/api/session", headers={"Cookie": f"{cookie_name}={p_tok}", "Origin": ORIGIN})
    else:
        rbac_summary["narrow_presets"][preset_name] = {"create_status": st_m, "skipped": True}

results["5.2_rbac_and_presets"] = rbac_summary

# Re-authenticate as example-operator for 5.3 - 5.7
_, _, op_tok, _, _ = sign_in_example("example-operator")
role_tokens["example-operator"] = op_tok

# 5.3 Optional cross-workspace isolation check (only if DATABASE_URL env var + --api-bin present)
def psql_env_from_database_url(base_env, url):
    env = dict(base_env)
    parsed = urllib.parse.urlparse(url)
    if parsed.hostname:
        env["PGHOST"] = parsed.hostname
    if parsed.port:
        env["PGPORT"] = str(parsed.port)
    if parsed.username is not None:
        env["PGUSER"] = urllib.parse.unquote(parsed.username)
    if parsed.password is not None:
        env["PGPASSWORD"] = urllib.parse.unquote(parsed.password)
        env.pop("PGPASSFILE", None)
    db_name = urllib.parse.unquote(parsed.path.lstrip("/"))
    if db_name:
        env["PGDATABASE"] = db_name
    qs = urllib.parse.parse_qs(parsed.query)
    if "sslmode" in qs and qs["sslmode"]:
        env["PGSSLMODE"] = qs["sslmode"][0]
    return env


db_url = os.environ.get("DATABASE_URL", "")
if db_url and SERVER_BIN and os.path.isfile(SERVER_BIN):
    ws2_id = "sec-scan-ws2"
    iso = {"executed": True, "cross_workspace_failures": []}
    try:
        psql_env = psql_env_from_database_url(os.environ, db_url)
        subprocess.run(
            ["psql", "-v", "ON_ERROR_STOP=1", "-c", f"INSERT INTO workspaces (id) VALUES ('{ws2_id}') ON CONFLICT DO NOTHING;"],
            env=psql_env,
            check=True,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
        )
        proc = subprocess.run(
            [SERVER_BIN, "issue-access", ws2_id, "ws2-operator", "operator"],
            env=os.environ.copy(),
            check=True,
            capture_output=True,
            text=True,
        )
        m = re.search(r"\b([0-9a-f]{64})\b", proc.stdout + "\n" + proc.stderr)
        if not m:
            iso["error"] = "could not parse one-time access code from issue-access output"
        else:
            st_ws2, rh_ws2, _ = raw_request(
                "POST",
                "/api/session",
                headers={"Content-Type": "application/json", "Origin": ORIGIN},
                body=json.dumps({"code": m.group(1)}).encode("utf-8"),
            )
            _, ws2_tok, _ = extract_cookie(rh_ws2)
            if st_ws2 != 204 or not ws2_tok:
                iso["error"] = f"ws2 sign-in failed: HTTP {st_ws2}"
            else:
                st_c, _, rb_c = raw_request(
                    "POST",
                    "/api/vendors",
                    headers={
                        "Cookie": f"{cookie_name}={ws2_tok}",
                        "Origin": ORIGIN,
                        "Content-Type": "application/json",
                    },
                    body=json.dumps({
                        "workspaceId": ws2_id,
                        "memberId": "ws2-operator",
                        "requestId": "sec-scan-ws2-vendor-1",
                        "name": "WS2 Isolated Vendor",
                        "service": "Log archival",
                        "ownerMemberId": "ws2-operator",
                        "dataShared": "internal",
                        "processingRole": "none",
                        "country": "Germany",
                    }).encode("utf-8"),
                )
                jb_c = json.loads(rb_c) if st_c in (200, 201) else {}
                ws2_vendor_id = (jb_c.get("vendor") or {}).get("id") or jb_c.get("id")
                if ws2_vendor_id:
                    st_real, _, rb_real = raw_request(
                        "GET",
                        f"/api/vendors/{ws2_vendor_id}",
                        headers={"Cookie": f"{cookie_name}={op_tok}"},
                    )
                    st_miss, _, rb_miss = raw_request(
                        "GET",
                        "/api/vendors/00000000-0000-0000-0000-000000000000",
                        headers={"Cookie": f"{cookie_name}={op_tok}"},
                    )
                    iso["ws1_to_ws2_vendor_status"] = st_real
                    iso["byte_identical_404"] = (st_real == 404 and st_miss == 404 and rb_real == rb_miss)
                    if not iso["byte_identical_404"]:
                        iso["cross_workspace_failures"].append(
                            {"probe": "ws1_to_ws2_vendor", "status": st_real, "miss_status": st_miss}
                        )
    except Exception as exc:
        iso["error"] = str(exc)
    results["5.3_cross_workspace_isolation"] = iso
else:
    results["5.3_cross_workspace_isolation"] = {
        "executed": False,
        "reason": "DATABASE_URL env var and/or --api-bin not supplied",
    }

# 5.4 Upload hardening & download/export header checks
def upload_doc(req_id, file_name, payload, content_type="application/octet-stream", digest=None):
    sha = digest if digest is not None else ("sha256:" + hashlib.sha256(payload).hexdigest())
    qs = urllib.parse.urlencode({
        "workspaceId": "approval-example",
        "memberId": "example-operator",
        "requestId": req_id,
        "title": f"Security Scan {req_id}",
        "classification": "internal",
        "ownerMemberId": "example-operator",
        "fileName": file_name,
        "sha256": sha,
    })
    return raw_request(
        "POST",
        f"/api/documents?{qs}",
        headers={
            "Cookie": f"{cookie_name}={op_tok}",
            "Origin": ORIGIN,
            "Content-Type": content_type,
        },
        body=payload,
    )

def inspect_dl_headers(header_list):
    hm = headers_multi(header_list)
    cd = (hm.get("content-disposition") or [""])[0]
    xcto = (hm.get("x-content-type-options") or [""])[0]
    csp = (hm.get("content-security-policy") or [""])[0]
    cc = (hm.get("cache-control") or [""])[0]
    return {
        "has_attachment": "attachment" in cd.lower(),
        "has_nosniff": xcto.lower() == "nosniff",
        "has_sandbox_csp": "sandbox" in csp.lower() and "default-src 'none'" in csp.lower(),
        "has_no_store": "no-store" in cc.lower(),
    }

upload_cases = {}
st_pdf, _, rb_pdf = upload_doc("scan-pdf-1", "scan-valid.pdf", MINIMAL_PDF, "application/pdf")
upload_cases["valid_pdf"] = st_pdf
jb_pdf = json.loads(rb_pdf) if st_pdf in (200, 201) else {}
uploaded_doc_id = (jb_pdf.get("document") or {}).get("id") or jb_pdf.get("id")
for label, fname, body, ct in (
    ("valid_png", "scan-valid.png", MINIMAL_PNG, "image/png"),
    ("valid_txt", "scan-valid.txt", b"Plain security scan text.\n", "text/plain"),
    ("valid_csv", "scan-valid.csv", b"col1,col2\nval1,val2\n", "text/csv"),
    ("neg_html_as_txt", "poly.txt", b"<!DOCTYPE html><html><script>alert(1)</script></html>", "text/plain"),
    ("neg_svg_as_txt", "poly.txt", b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>", "text/plain"),
    ("neg_double_ext", "report.pdf.exe", MINIMAL_PDF, "application/pdf"),
    ("neg_pdf_magic_mismatch", "fake.pdf", b"not a pdf", "application/pdf"),
    ("neg_bidi_name", "scan-\u202efdp.pdf", MINIMAL_PDF, "application/pdf"),
    ("neg_forward_slash_traversal", "../outside.pdf", MINIMAL_PDF, "application/pdf"),
    ("neg_backslash_traversal", "..\\outside.pdf", MINIMAL_PDF, "application/pdf"),
):
    st_u, _, _ = upload_doc(f"scan-{label}", fname, body, ct)
    upload_cases[label] = st_u

download_header_checks = {}
def check_dl(name, method, path, body_obj=None):
    hdrs = {"Cookie": f"{cookie_name}={op_tok}"}
    payload = None
    if method != "GET":
        hdrs["Origin"] = ORIGIN
    if body_obj is not None:
        hdrs["Content-Type"] = "application/json"
        payload = json.dumps(body_obj).encode("utf-8")
    st_d, rh_d, _ = raw_request(method, path, headers=hdrs, body=payload)
    st_u, _, _ = raw_request(method, path, headers={"Origin": ORIGIN} if method != "GET" else {}, body=payload)
    download_header_checks[name] = {
        "status": st_d,
        "unauth_status": st_u,
        "headers": inspect_dl_headers(rh_d),
    }

if uploaded_doc_id:
    check_dl("document_version_download", "GET", f"/api/documents/{uploaded_doc_id}/versions/1/download")
check_dl("processing_activities_direct_export", "GET", "/api/processing-activities/export?role=controller&format=json")
check_dl("workspace_activity_export", "GET", "/api/workspace/activity/export?format=csv&from=2026-01-01&to=2027-01-01")
check_dl("policy_revision_export", "GET", "/api/program/policies/1/revisions/1/export")
check_dl("dsr_export", "POST", "/api/data-subject-requests/export", {
    "workspaceId": "approval-example",
    "memberId": "example-operator",
    "periodFrom": "2026-01-01",
    "periodUntil": "2027-01-01",
})

# Check seeded applicability statement, SoA, risk snapshot, and processing-activity exports when present
for list_name, list_path, key_name, export_tmpl, method in (
    ("processing_activity_export_download", "/api/processing-activities/exports", "exports", "/api/processing-activities/exports/{id}/download", "GET"),
    ("applicability_statement_export", "/api/program/applicability-statements", "statements", "/api/program/applicability-statements/{id}/export", "POST"),
    ("iso27001_soa_export", "/api/iso-27001/soa-versions", "versions", "/api/iso-27001/soa-versions/{id}/export", "POST"),
    ("risk_snapshot_export", "/api/program/risks/snapshots", "snapshots", "/api/program/risks/snapshots/{id}/export", "POST"),
):
    st_l, _, rb_l = raw_request("GET", list_path, headers={"Cookie": f"{cookie_name}={op_tok}"})
    if st_l == 200:
        items = (json.loads(rb_l) or {}).get(key_name) or []
        if items and items[0].get("id"):
            body_obj = {"workspaceId": "approval-example", "memberId": "example-operator"} if method == "POST" else None
            check_dl(list_name, method, export_tmpl.format(id=items[0]["id"]), body_obj)

results["5.4_uploads_and_downloads"] = {
    "upload_cases": upload_cases,
    "download_header_checks": download_header_checks,
}

# 5.5 Security headers audit
audit_headers = [
    "content-security-policy",
    "x-content-type-options",
    "x-frame-options",
    "referrer-policy",
    "strict-transport-security",
    "permissions-policy",
    "cache-control",
    "cross-origin-opener-policy",
    "cross-origin-resource-policy",
    "server",
    "x-powered-by",
]
header_audit = {}
for label, path, use_auth in (
    ("root_html", "/", False),
    ("api_health", "/api/health", False),
    ("api_session_auth", "/api/session", True),
    ("api_check_summaries_auth", "/api/check-summaries", True),
):
    hdrs = {"Cookie": f"{cookie_name}={op_tok}"} if use_auth else {}
    st, rh, _ = raw_request("GET", path, headers=hdrs)
    hm = headers_multi(rh)
    header_audit[label] = {
        "status": st,
        "present": {k: hm[k] for k in audit_headers if k in hm},
        "missing": [k for k in audit_headers[:9] if k not in hm],
    }
results["5.5_security_headers"] = header_audit

# 5.6 CSRF / Origin protection
csrf_failures = []
csrf_checked = 0
csrf_targets = (
    ("POST", "/api/example/session", False, b'{"memberId":"example-operator"}'),
    ("POST", "/api/session", False, b'{"code":"0000000000000000000000000000000000000000000000000000000000000000"}'),
    ("POST", "/api/members", True, b"{}"),
    ("PUT", "/api/trust-center/settings", True, b"{}"),
)
for method, path, need_auth, payload in csrf_targets:
    base = [("Cookie", f"{cookie_name}={op_tok}")] if need_auth else []
    for case, extra in (
        ("no_origin", [("Content-Type", "application/json")]),
        ("evil_origin", [("Origin", "https://evil.example"), ("Content-Type", "application/json")]),
        ("null_origin", [("Origin", "null"), ("Content-Type", "application/json")]),
        ("duplicate_origin", [("Origin", ORIGIN), ("Origin", "https://evil.example"), ("Content-Type", "application/json")]),
        ("simple_text_plain", [("Origin", "https://evil.example"), ("Content-Type", "text/plain")]),
        ("simple_form", [("Origin", "https://evil.example"), ("Content-Type", "application/x-www-form-urlencoded")]),
    ):
        st, _, _ = raw_request(method, path, headers=base + extra, body=payload)
        csrf_checked += 1
        if st != 403:
            csrf_failures.append({"case": case, "method": method, "path": path, "status": st})

results["5.6_csrf_origin_protection"] = {
    "probes": csrf_checked,
    "failures": csrf_failures,
}

# 5.7 CORS policy
cors_failures = []
cors_checked = 0
for path in ("/api/check-summaries", "/api/session", "/api/health"):
    for bad_origin in ("https://evil.example", "null", f"{ORIGIN}.evil.example"):
        for method in ("OPTIONS", "GET", "POST"):
            st, rh, _ = raw_request(
                method,
                path,
                headers={"Origin": bad_origin, "Cookie": f"{cookie_name}={op_tok}"},
            )
            hm = headers_multi(rh)
            cors_checked += 1
            if "access-control-allow-origin" in hm or "access-control-allow-credentials" in hm:
                cors_failures.append({"method": method, "path": path, "origin": bad_origin, "status": st})

results["5.7_cors_policy"] = {
    "probes": cors_checked,
    "failures": cors_failures,
}

if INCLUDE_RATE_LIMIT:
    throttled_at = None
    retry_after = None
    for idx in range(1, 20):
        st_rl, rh_rl, _ = raw_request(
            "POST",
            "/api/session",
            headers={"Origin": ORIGIN, "Content-Type": "application/json"},
            body=json.dumps({"code": f"{idx:064x}"}).encode("utf-8"),
        )
        if st_rl == 429:
            throttled_at = idx
            retry_after = headers_multi(rh_rl).get("retry-after", [None])[0]
            break
    results["5.1_signin_rate_limiting"] = {
        "throttled_at_attempt": throttled_at,
        "retry_after": retry_after,
    }

with open(OUT_FILE, "w", encoding="utf-8") as fh:
    json.dump(results, fh, indent=2)
print(
    f"Area 5 Suite A done: unauth_failures={len(unauth_failures)}, "
    f"csrf_failures={len(csrf_failures)}, cors_failures={len(cors_failures)}"
)
PY

  log "Area 5 Suite B: launching headless OWASP ZAP (-silent, -dir, per-run 0600 API key)"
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
  "$TOOLS_DIR/jre/bin/java" -XX:ActiveProcessorCount=8 -Xmx4g \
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
    -config telemetry.enabled=false \
    > "$dir/zap/zap-stdout.log" 2>&1 &
  ZAP_PID="$!"

  OC_ZAP_PORT="$ZAP_PORT" \
  OC_ZAP_KEY_FILE="$ZAP_API_KEY_FILE" \
  OC_ZAP_TARGET="$TARGET_URL" \
  OC_ZAP_ORIGIN="$origin" \
  OC_ZAP_OPENAPI="$SRC_DIR/apps/web/openapi.json" \
  OC_ZAP_OUT_DIR="$dir/zap" \
  OC_ZAP_TMP_DIR="$zap_tmp" \
  python3 - <<'PY'
import collections
import http.client
import json
import os
import re
import time
import urllib.parse
import urllib.request

ZPORT = int(os.environ["OC_ZAP_PORT"])
KEY_FILE = os.environ["OC_ZAP_KEY_FILE"]
TARGET = os.environ["OC_ZAP_TARGET"].rstrip("/")
ORIGIN = os.environ["OC_ZAP_ORIGIN"].rstrip("/")
OPENAPI_SRC = os.environ["OC_ZAP_OPENAPI"]
OUT_DIR = os.environ["OC_ZAP_OUT_DIR"]
TMP_DIR = os.environ["OC_ZAP_TMP_DIR"]

API_KEY = ""
with open(KEY_FILE, "r", encoding="utf-8") as fh:
    for line in fh:
        if line.startswith("api.key="):
            API_KEY = line.split("=", 1)[1].strip()
            break
if not API_KEY:
    raise SystemExit("Failed to read per-run ZAP API key")

EXCLUDED_PATH_PREFIXES = (
    "/api/session",
    "/api/example/session",
    "/api/auth/",
    "/api/members",
    "/api/oidc/",
)
EXCLUDED_REGEXES = [
    r"^.*/api/session.*$",
    r"^.*/api/example/session.*$",
    r"^.*/api/auth/.*$",
    r"^.*/api/members.*$",
    r"^.*/api/oidc/.*$",
    r"^.*/api/connectors/.*/disconnect.*$",
    r"^.*/api/api-tokens/.*/revoke.*$",
]


def zap_api(endpoint, params=None, timeout=60):
    qs = urllib.parse.urlencode(params or {})
    url = f"http://127.0.0.1:{ZPORT}/JSON/{endpoint}" + (f"?{qs}" if qs else "")
    req = urllib.request.Request(url, headers={"X-ZAP-API-Key": API_KEY})
    with urllib.request.urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


# Wait for ZAP daemon readiness
ready = False
for _ in range(90):
    try:
        v = zap_api("core/view/version/", timeout=5)
        if v.get("version"):
            ready = True
            break
    except Exception:
        time.sleep(1)
if not ready:
    raise SystemExit("Timed out waiting for headless ZAP daemon to start")

with open(OPENAPI_SRC, "r", encoding="utf-8") as fh:
    spec = json.load(fh)
spec["servers"] = [{"url": TARGET}]
filtered_paths = {}
excluded_paths = []
get_paths = []
for p, methods in spec.get("paths", {}).items():
    if p.startswith(EXCLUDED_PATH_PREFIXES) or "/disconnect" in p or "/revoke" in p:
        excluded_paths.append(p)
        continue
    filtered_paths[p] = methods
    if "get" in methods and "{" not in p:
        get_paths.append(p)
spec["paths"] = filtered_paths
openapi_safe = os.path.join(TMP_DIR, "openapi-target-safe.json")
with open(openapi_safe, "w", encoding="utf-8") as fh:
    json.dump(spec, fh)

parsed_t = urllib.parse.urlparse(TARGET)
THOST = parsed_t.hostname
TPORT = parsed_t.port or 80


def sign_in_role(member_id):
    conn = http.client.HTTPConnection(THOST, TPORT, timeout=15)
    body = json.dumps({"memberId": member_id}).encode("utf-8")
    conn.request("POST", "/api/example/session", body=body, headers={"Content-Type": "application/json", "Origin": ORIGIN})
    resp = conn.getresponse()
    hdrs = resp.getheaders()
    resp.read()
    conn.close()
    for k, v in hdrs:
        if k.lower() == "set-cookie":
            first = v.split(";", 1)[0].strip()
            if first.startswith(("oc_loopback_session=", "__Host-oc_session=")):
                return first
    raise RuntimeError(f"sign-in failed for {member_id}: HTTP {resp.status}")


def check_session_alive(cookie_pair):
    conn = http.client.HTTPConnection(THOST, TPORT, timeout=15)
    conn.request("GET", "/api/session", headers={"Cookie": cookie_pair})
    resp = conn.getresponse()
    resp.read()
    conn.close()
    return resp.status == 200


def clear_replacer():
    for rule in zap_api("replacer/view/rules/").get("rules", []):
        desc = rule.get("description", "")
        if desc.startswith("oc-scan-"):
            zap_api("replacer/action/removeRule/", {"description": desc})


proxy_opener = urllib.request.build_opener(
    urllib.request.ProxyHandler({"http": f"http://127.0.0.1:{ZPORT}"})
)

summary = {"target": TARGET, "origin": ORIGIN, "passes": {}}
for label, member_id in (
    ("unauth", None),
    ("operator", "example-operator"),
    ("reviewer", "example-reviewer"),
    ("tester", "example-tester"),
    ("participant", "example-participant"),
):
    zap_api("core/action/newSession/", {"name": f"scan-{label}", "overwrite": "true"})
    for rx in EXCLUDED_REGEXES:
        zap_api("core/action/excludeFromProxy/", {"regex": rx})
        zap_api("spider/action/excludeFromScan/", {"regex": rx})
    clear_replacer()

    cookie_pair = None
    alive_before = None
    if member_id:
        cookie_pair = sign_in_role(member_id)
        alive_before = check_session_alive(cookie_pair)
        zap_api("replacer/action/addRule/", {
            "description": f"oc-scan-cookie-{label}",
            "enabled": "true",
            "matchType": "REQ_HEADER",
            "matchRegex": "false",
            "matchString": "Cookie",
            "replacement": cookie_pair,
        })
        zap_api("replacer/action/addRule/", {
            "description": f"oc-scan-origin-{label}",
            "enabled": "true",
            "matchType": "REQ_HEADER",
            "matchRegex": "false",
            "matchString": "Origin",
            "replacement": ORIGIN,
        })

    zap_api("openapi/action/importFile/", {"file": openapi_safe, "target": TARGET}, timeout=120)
    scan_id = zap_api("spider/action/scan/", {"url": TARGET + "/", "maxChildren": "50"}).get("scan", "0")
    for _ in range(120):
        if int(zap_api("spider/view/status/", {"scanId": scan_id}).get("status", "100")) >= 100:
            break
        time.sleep(1)

    for gp in get_paths:
        try:
            with proxy_opener.open(TARGET + gp, timeout=10) as r:
                r.read()
        except Exception:
            pass

    for _ in range(120):
        rem = int(zap_api("pscan/view/recordsToScan/").get("recordsToScan", "0"))
        if rem == 0:
            break
        time.sleep(1)

    alive_after = check_session_alive(cookie_pair) if cookie_pair else None
    msgs = zap_api("core/view/messages/", {"baseurl": TARGET, "start": "0", "count": "1000"}).get("messages", [])
    api_200 = set()
    for m in msgs:
        rh = m.get("responseHeader", "")
        rq = m.get("requestHeader", "")
        if " 200 " in rh.splitlines()[0] if rh else False:
            parts = rq.splitlines()[0].split() if rq else []
            if len(parts) >= 2 and "/api/" in parts[1]:
                api_200.add(urllib.parse.urlparse(parts[1]).path)

    alerts = zap_api("core/view/alerts/", {"baseurl": TARGET, "start": "0", "count": "5000"}).get("alerts", [])
    risks = collections.Counter(a.get("risk", "Unknown") for a in alerts)
    with open(os.path.join(OUT_DIR, f"alerts-{label}.json"), "w", encoding="utf-8") as fh:
        json.dump(
            {
                "role": label,
                "session_alive_before": alive_before,
                "session_alive_after": alive_after,
                "total_messages": len(msgs),
                "api_200_count": len(api_200),
                "alert_count": len(alerts),
                "risk_counts": dict(risks),
                "alerts": alerts,
            },
            fh,
            indent=2,
        )
    summary["passes"][label] = {
        "session_alive_before": alive_before,
        "session_alive_after": alive_after,
        "total_messages": len(msgs),
        "api_200_count": len(api_200),
        "authenticated_200_ok": len(api_200) > 0,
        "alert_count": len(alerts),
        "risk_counts": dict(risks),
    }
    clear_replacer()

with open(os.path.join(OUT_DIR, "zap-summary.json"), "w", encoding="utf-8") as fh:
    json.dump(summary, fh, indent=2)
print(f"Area 5 Suite B ZAP scan complete across {len(summary['passes'])} auth states")
PY

  shutdown_zap_if_running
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
  mkdir -p "$fuzz_dir/fuzz_targets" "$fuzz_dir/corpus"
  register_cleanup "$fuzz_dir/target"

  cat > "$fuzz_dir/Cargo.toml" <<EOF
[package]
name = "open-compliance-fuzz-public"
version = "0.0.0"
edition = "2024"
publish = false

[package.metadata]
cargo-fuzz = true

[workspace]
members = ["."]

[dependencies]
libfuzzer-sys = "0.4"
open-compliance-controls = { path = "$SRC_DIR/apps/api/crates/controls" }
open-compliance-audit = { path = "$SRC_DIR/apps/api/crates/audit" }

[[bin]]
name = "prowler_json"
path = "fuzz_targets/prowler_json.rs"
test = false
doc = false
bench = false

[[bin]]
name = "uploaded_evidence"
path = "fuzz_targets/uploaded_evidence.rs"
test = false
doc = false
bench = false

[[bin]]
name = "csv_redaction"
path = "fuzz_targets/csv_redaction.rs"
test = false
doc = false
bench = false

[[bin]]
name = "csv_change_records_public"
path = "fuzz_targets/csv_change_records_public.rs"
test = false
doc = false
bench = false

[[bin]]
name = "migration_archives"
path = "fuzz_targets/migration_archives.rs"
test = false
doc = false
bench = false
EOF

  cat > "$fuzz_dir/fuzz_targets/prowler_json.rs" <<'RS'
#![no_main]
use std::io::Cursor;
use libfuzzer_sys::fuzz_target;
use open_compliance_controls::prowler_imports::{check_identity, parser};

fuzz_target!(|data: &[u8]| {
    const MAX_BYTES: usize = 64 * 1024;
    if let Ok(report) = parser::parse_stream(Cursor::new(data), MAX_BYTES, None, false) {
        assert!(report.source_size_bytes <= MAX_BYTES);
        assert_eq!(report.source_sha256.len(), 64);
        if let Some(first) = report.findings.first() {
            let _ = check_identity::check_id_for_parsed(&report, first);
        }
    }
    let _ = parser::parse_stream(Cursor::new(data), MAX_BYTES, Some("111122223333"), true);
});
RS

  cat > "$fuzz_dir/fuzz_targets/uploaded_evidence.rs" <<'RS'
#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_controls::evidence_documents::{
    attachment, settings::DocumentLimits, unsafe_file_name_char, verify_import_file,
};

fn check_headers(ct: &str, name: &str, payload: &[u8]) {
    let resp = attachment(ct, name, payload.to_vec());
    let headers = resp.headers();
    assert_eq!(
        headers.get("x-content-type-options").and_then(|v| v.to_str().ok()),
        Some("nosniff")
    );
    assert_eq!(
        headers.get("content-security-policy").and_then(|v| v.to_str().ok()),
        Some("sandbox; default-src 'none'")
    );
    let disp = headers
        .get("content-disposition")
        .and_then(|v| v.to_str().ok())
        .expect("valid ASCII Content-Disposition");
    assert!(disp.starts_with("attachment"));
    assert!(!disp.contains('\r') && !disp.contains('\n'));
}

fuzz_target!(|data: &[u8]| {
    let limits = DocumentLimits::default();
    for fname in ["evidence.pdf", "evidence.png", "evidence.txt", "evidence.csv"] {
        if let Ok(verified) = verify_import_file(&limits, fname, data) {
            assert_eq!(verified.digest.len(), 64);
            assert!(!verified.file_name.chars().any(unsafe_file_name_char));
            check_headers(&verified.content_type, &verified.file_name, data);
        }
    }
    let fuzz_name = String::from_utf8_lossy(&data[..data.len().min(300)]);
    let _ = verify_import_file(&limits, &fuzz_name, b"%PDF-1.7\nbody");
    check_headers("application/pdf", &fuzz_name, b"%PDF-1.7\n");
});
RS

  cat > "$fuzz_dir/fuzz_targets/csv_redaction.rs" <<'RS'
#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_audit::evidence_retention::redactions::redact_csv_terms_bounded;

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let terms = vec!["secret".to_owned(), "password".to_owned(), "token".to_owned(), "\"".to_owned()];
    if let Ok((out, _)) = redact_csv_terms_bounded(text, &terms, 64 * 1024) {
        assert!(out.len() <= 64 * 1024);
    }
});
RS

  cat > "$fuzz_dir/fuzz_targets/csv_change_records_public.rs" <<'RS'
#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_controls::change_records::{
    ChangeCategory, ChangeType,
    csv_import::{
        compute_dedup_key, parse_category, parse_change_type, parse_flexible_timestamp,
        parse_outcome,
    },
};

fuzz_target!(|data: &[u8]| {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let category = parse_category(text).unwrap_or(ChangeCategory::CloudConsoleAndIam);
    let change_type = parse_change_type(text).unwrap_or(ChangeType::Normal);
    let _ = parse_outcome(text);
    let ts = parse_flexible_timestamp(text);
    let _ = compute_dedup_key(
        text,
        Some(text),
        None,
        text,
        category,
        change_type,
        None,
        ts,
        ts,
        text,
    );
    let _ = compute_dedup_key(
        text,
        None,
        None,
        text,
        category,
        change_type,
        Some(1),
        ts,
        None,
        text,
    );
});
RS

  cat > "$fuzz_dir/fuzz_targets/migration_archives.rs" <<'RS'
#![no_main]
use libfuzzer_sys::fuzz_target;
use open_compliance_audit::platform_migration::{
    archive::parse_ciso_backup_archive,
    drata_snapshot::parse_drata_snapshot,
    html::{PolicyTextOutcome, convert_policy_html},
};

fuzz_target!(|data: &[u8]| {
    let _ = parse_ciso_backup_archive(data);
    let _ = parse_drata_snapshot(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let converted = convert_policy_html(text);
        if let PolicyTextOutcome::Valid { text: out, char_count } = converted.outcome {
            assert!(char_count <= 16_000);
            assert_eq!(out.chars().count(), char_count);
        }
    }
});
RS

  log "Area 6: sequential cargo +nightly fuzz build"
  (
    cd "$fuzz_dir"
    RUSTUP_HOME="$TOOLS_DIR/fuzz-rustup" \
    CARGO_HOME="$TOOLS_DIR/fuzz-cargo" \
    PATH="$TOOLS_DIR/fuzz-cargo/bin:$HOME/.cargo/bin:$PATH" \
      cargo +nightly fuzz build --fuzz-dir "$fuzz_dir"
  ) > "$dir/logs/build.log" 2>&1

  local targets=(prowler_json uploaded_evidence csv_redaction csv_change_records_public migration_archives)
  local pids=()
  local t bin
  for t in "${targets[@]}"; do
    mkdir -p "$fuzz_dir/corpus/$t"
    bin="$fuzz_dir/target/x86_64-unknown-linux-gnu/release/$t"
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
    pids+=("$!")
  done

  local pid
  for pid in "${pids[@]}"; do
    wait "$pid" || true
  done

  # Always reclaim 10+ GiB fuzz target artifacts immediately after writing logs.
  rm -rf "$fuzz_dir/target"
  log "Area 6 complete (target/ reclaimed) -> $dir"
}

main() {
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
