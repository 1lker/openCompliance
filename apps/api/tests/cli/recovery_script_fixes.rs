//! Regression tests for `scripts/workspace-recovery.sh`, `scripts/test-workspace-recovery.sh`,
//! and `scripts/test-separated-evidence-recovery.sh` (PR #318 findings 318-5, 318-6, 318-10,
//! 318-11, 318-14, 318-17, 318-18, and Product Owner Decisions 2 & 3).

use std::{
    collections::BTreeSet,
    fs,
    os::unix::fs::PermissionsExt,
    panic::AssertUnwindSafe,
    path::{Path, PathBuf},
    process::Command,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use futures_util::FutureExt;
use open_compliance_core::{
    access,
    canonical_json::sha256_hex as sha256_bytes,
    evidence_store::{EvidenceStore, MAX_OBJECT_BYTES},
    scratch_database::ScratchDatabase,
};
use serde_json::{Value, json};
use url::Url;

const TEST_DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn recovery_script() -> PathBuf {
    repo_root().join("scripts/workspace-recovery.sh")
}

fn write_file_mode(path: &Path, content: &[u8], mode: u32) {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).unwrap();
    }
    fs::write(path, content).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

fn write_executable(path: &Path, script: &str) {
    write_file_mode(path, script.as_bytes(), 0o755);
}

fn run_recovery_with_path(
    args: &[&str],
    path_env: &str,
    extra_env: &[(&str, &str)],
) -> (i32, String, String) {
    let mut cmd = Command::new("sh");
    cmd.arg(recovery_script())
        .args(args)
        .env_clear()
        .env("PATH", path_env);
    for (k, v) in extra_env {
        cmd.env(k, v);
    }
    let output = cmd.output().unwrap();
    (
        output.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&output.stdout).into_owned(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

fn prepend_path(bin_dir: &Path) -> String {
    let current = std::env::var("PATH").unwrap_or_else(|_| "/usr/bin:/bin".to_owned());
    format!("{}:{current}", bin_dir.display())
}

fn install_stub_docker(bin_dir: &Path) {
    let stub = r#"#!/bin/sh
set -eu

if [ -n "${STUB_DOCKER_LOG:-}" ]; then
    if [ "$#" -gt 0 ]; then
        printf '%s\037' "$@" >> "$STUB_DOCKER_LOG"
    fi
    printf '\036' >> "$STUB_DOCKER_LOG"
fi

if [ "$#" -eq 0 ]; then
    exit 1
fi

case "$1" in
    compose)
        for tok in "$@"; do
            if [ "$tok" = "config" ]; then
                cat "$STUB_COMPOSE_JSON"
                exit 0
            fi
        done
        exit 0
        ;;
    network)
        if [ "$#" -ge 3 ] && [ "$2" = "inspect" ]; then
            if [ "${STUB_NETWORK_EXISTS:-0}" = "1" ]; then
                exit 0
            else
                exit 1
            fi
        fi
        exit 0
        ;;
    run)
        if [ -n "${STUB_DOCKER_SERVICE_LOG:-}" ]; then
            prev=""
            for tok in "$@"; do
                if [ "$prev" = "-v" ]; then
                    case "$tok" in
                        *:/tmp/pg_service.conf:ro*)
                            host_file="${tok%%:*}"
                            if [ -f "$host_file" ]; then
                                cp "$host_file" "$STUB_DOCKER_SERVICE_LOG"
                            fi
                            ;;
                    esac
                fi
                prev="$tok"
            done
        fi

        shift
        while [ "$#" -gt 0 ]; do
            case "$1" in
                --network|-v|-e)
                    if [ "$#" -ge 2 ]; then
                        shift 2
                    else
                        shift
                    fi
                    ;;
                -*)
                    shift
                    ;;
                *)
                    shift
                    break
                    ;;
            esac
        done

        if [ "$#" -eq 0 ]; then
            exit 1
        fi

        case "$1" in
            psql)
                sql=""
                for tok in "$@"; do
                    case "$tok" in
                        --command=*) sql="${tok#--command=}" ;;
                    esac
                done
                case "$sql" in
                    *server_version_num*)
                        printf '%s\n' "${STUB_SERVER_VERSION_NUM:-160004}"
                        exit 0
                        ;;
                    *_sqlx_migrations*)
                        printf 't\n'
                        exit 0
                        ;;
                    *"statement_timestamp()"*)
                        printf '2026-12-07T00:00:00Z\n'
                        exit 0
                        ;;
                    *connector_inventory*)
                        printf '%s\n' "${STUB_DB_SECRET_REFS:-}"
                        exit 0
                        ;;
                    *pg_catalog.pg_namespace*)
                        printf 't\n'
                        exit 0
                        ;;
                esac
                exit 0
                ;;
            pg_dump)
                printf 'STUB_PG_DUMP_BYTES'
                exit 0
                ;;
            sh)
                script="${3:-}"
                case "$script" in
                    *pg_restore*awk*|*awk*pg_restore*|*pg_restore*--single-transaction*|*--single-transaction*pg_restore*)
                        cat >/dev/null
                        exit 0
                        ;;
                esac
                exit 0
                ;;
        esac
        exit 0
        ;;
esac

exit 0
"#;
    write_executable(&bin_dir.join("docker"), stub);
}

fn install_stub_host_pg(bin_dir: &Path) {
    let psql = r#"#!/bin/sh
set -eu

if [ -n "${STUB_HOST_SERVICE_LOG:-}" ] && [ -n "${PGSERVICEFILE:-}" ] && [ -f "$PGSERVICEFILE" ]; then
    cp "$PGSERVICEFILE" "$STUB_HOST_SERVICE_LOG"
fi

sql=""
for tok in "$@"; do
    if [ "$tok" = "--version" ]; then
        printf 'psql (PostgreSQL) %s\n' "${STUB_HOST_PG_VERSION:-16.4}"
        exit 0
    fi
    case "$tok" in
        --command=*) sql="${tok#--command=}" ;;
    esac
done

case "$sql" in
    *server_version_num*)
        printf '%s\n' "${STUB_SERVER_VERSION_NUM:-160004}"
        exit 0
        ;;
    *_sqlx_migrations*)
        printf 't\n'
        exit 0
        ;;
    *"statement_timestamp()"*)
        printf '2026-12-07T00:00:00Z\n'
        exit 0
        ;;
    *connector_inventory*)
        printf '%s\n' "${STUB_DB_SECRET_REFS:-}"
        exit 0
        ;;
    *pg_catalog.pg_namespace*)
        printf 't\n'
        exit 0
        ;;
esac

exit 0
"#;
    let pg_dump = r#"#!/bin/sh
set -eu

for tok in "$@"; do
    if [ "$tok" = "--version" ]; then
        printf 'pg_dump (PostgreSQL) %s\n' "${STUB_HOST_PG_VERSION:-16.4}"
        exit 0
    fi
done

if [ -n "${STUB_PG_DUMP_LOG:-}" ]; then
    (IFS=' '; printf '%s\n' "$*") >> "$STUB_PG_DUMP_LOG"
fi

printf 'STUB_PG_DUMP_BYTES'
exit 0
"#;
    let pg_restore = r#"#!/bin/sh
set -eu

for tok in "$@"; do
    if [ "$tok" = "--version" ]; then
        printf 'pg_restore (PostgreSQL) %s\n' "${STUB_HOST_PG_VERSION:-16.4}"
        exit 0
    fi
done

for tok in "$@"; do
    if [ "$tok" = "--list" ]; then
        printf '1; 0 0 TABLE DATA public _sqlx_migrations postgres\n'
        exit 0
    fi
done

for tok in "$@"; do
    case "$tok" in
        --file=*)
            out_path="${tok#--file=}"
            if [ "$out_path" != "-" ]; then
                printf '%s\n' '-- stub restore sql' > "$out_path"
            fi
            exit 0
            ;;
    esac
done

exit 0
"#;
    write_executable(&bin_dir.join("psql"), psql);
    write_executable(&bin_dir.join("pg_dump"), pg_dump);
    write_executable(&bin_dir.join("pg_restore"), pg_restore);
}

fn read_docker_runs(log_path: &Path) -> Vec<Vec<String>> {
    fs::read_to_string(log_path)
        .unwrap_or_default()
        .split('\x1e')
        .filter(|record| !record.is_empty())
        .map(|record| {
            let trimmed = record.strip_suffix('\x1f').unwrap_or(record);
            trimmed.split('\x1f').map(str::to_owned).collect::<Vec<_>>()
        })
        .filter(|args| args.first().is_some_and(|cmd| cmd == "run"))
        .collect()
}

// ---------------------------------------------------------------------------
// 318-5 (P1): Verify Docker network existence before passing --network
// ---------------------------------------------------------------------------

#[test]
fn compose_external_pg_omits_nonexistent_network_and_uses_existing_network() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_docker(&bin_dir);

    let url_file = temp.path().join("target_database_url");
    write_file_mode(
        &url_file,
        b"postgres://extuser:extpass@db.external.example:5432/opencompliance\n",
        0o600,
    );

    let compose_json = temp.path().join("compose.json");
    let model = json!({
        "services": {
            "app": {
                "environment": {
                    "DATABASE_URL_FILE": "/run/secrets/open_compliance_database_url"
                },
                "secrets": ["open_compliance_database_url"]
            }
        },
        "secrets": {
            "open_compliance_database_url": {
                "file": url_file.to_str().unwrap()
            }
        },
        "networks": {
            "default": {
                "name": "open-compliance-recovered_default"
            }
        }
    });
    fs::write(&compose_json, serde_json::to_string(&model).unwrap()).unwrap();

    let path_env = prepend_path(&bin_dir);

    // Case A: `<project>_default` does NOT exist (fresh external-PostgreSQL Compose project).
    let log_absent = temp.path().join("docker-absent.log");
    let backup_absent = temp.path().join("backup-absent");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_absent.to_str().unwrap(),
            "-p",
            "open-compliance-recovered",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_DOCKER_LOG", log_absent.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_json.to_str().unwrap()),
            ("STUB_NETWORK_EXISTS", "0"),
            ("STUB_SERVER_VERSION_NUM", "160004"),
        ],
    );
    assert_eq!(
        code, 0,
        "backup failed when default network does not exist.\nstdout: {stdout}\nstderr: {stderr}"
    );
    let runs_absent = read_docker_runs(&log_absent);
    assert!(
        !runs_absent.is_empty(),
        "expected docker run invocations for external PG client"
    );
    for run_args in &runs_absent {
        assert!(
            !run_args.iter().any(|arg| arg == "--network"),
            "docker run must omit --network when resolved network does not exist: {run_args:?}"
        );
    }

    // Case B: `<project>_default` DOES exist.
    let log_present = temp.path().join("docker-present.log");
    let backup_present = temp.path().join("backup-present");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_present.to_str().unwrap(),
            "-p",
            "open-compliance-recovered",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_DOCKER_LOG", log_present.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_json.to_str().unwrap()),
            ("STUB_NETWORK_EXISTS", "1"),
            ("STUB_SERVER_VERSION_NUM", "160004"),
        ],
    );
    assert_eq!(
        code, 0,
        "backup failed when default network exists.\nstdout: {stdout}\nstderr: {stderr}"
    );
    let runs_present = read_docker_runs(&log_present);
    assert!(
        !runs_present.is_empty(),
        "expected docker run invocations for external PG client"
    );
    for run_args in &runs_present {
        let net_pos = run_args
            .iter()
            .position(|arg| arg == "--network")
            .unwrap_or_else(|| panic!("expected --network when network exists, got: {run_args:?}"));
        assert_eq!(
            run_args.get(net_pos + 1).map(String::as_str),
            Some("open-compliance-recovered_default"),
            "unexpected --network target in {run_args:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 318-6 (P1): Direct-mode URL parsing fails cleanly without leaking password
// ---------------------------------------------------------------------------

#[test]
fn direct_mode_malformed_database_url_fails_without_leaking_password() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_host_pg(&bin_dir);
    let path_env = prepend_path(&bin_dir);

    let cases: [(&str, &[u8], &str); 3] = [
        (
            "hash-in-password",
            b"postgres://user:S3CR3T_HASH_PW_8192#frag@db.example:5432/app\n",
            "S3CR3T_HASH_PW_8192",
        ),
        (
            "fragment-after-numeric-port",
            b"postgres://user:5432#S3CR3T_FRAG_PW_7341@db.example:5432/app\n",
            "S3CR3T_FRAG_PW_7341",
        ),
        (
            "invalid-utf8-bytes",
            b"postgres://user:RAW_UTF8_PW_6123\xff@db.example:5432/app\n",
            "RAW_UTF8_PW_6123",
        ),
    ];

    for (label, raw_bytes, sentinel) in cases {
        let url_file = temp.path().join(format!("url-{label}"));
        write_file_mode(&url_file, raw_bytes, 0o600);
        let backup_dir = temp.path().join(format!("backup-{label}"));

        let (code, stdout, stderr) = run_recovery_with_path(
            &[
                "backup",
                backup_dir.to_str().unwrap(),
                "--database-url-file",
                url_file.to_str().unwrap(),
            ],
            &path_env,
            &[],
        );

        assert_ne!(code, 0, "malformed URL case `{label}` must exit non-zero");
        assert!(
            !stdout.contains(sentinel) && !stderr.contains(sentinel),
            "case `{label}` leaked password sentinel `{sentinel}`!\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !stdout.contains("Traceback")
                && !stderr.contains("Traceback")
                && !stderr.contains("ValueError"),
            "case `{label}` printed a Python traceback!\nstdout: {stdout}\nstderr: {stderr}"
        );
        assert!(
            !backup_dir.exists(),
            "case `{label}` must not create backup directory on URL parse failure"
        );
    }
}

// ---------------------------------------------------------------------------
// 318-10 (P2): Code-derived secret manifest + bind-mounted dir + fail-safe *_FILE
// ---------------------------------------------------------------------------

fn strip_cfg_test_items(source: &str) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let mut out = Vec::with_capacity(lines.len());
    let mut i = 0;
    while i < lines.len() {
        let trimmed = lines[i].trim_start();
        if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(any(test,") {
            i += 1;
            while i < lines.len() && lines[i].trim_start().starts_with("#[") {
                i += 1;
            }
            let mut depth: i32 = 0;
            let mut saw_brace = false;
            while i < lines.len() {
                let code = lines[i].split("//").next().unwrap_or("");
                for ch in code.chars() {
                    if ch == '{' {
                        depth += 1;
                        saw_brace = true;
                    } else if ch == '}' {
                        depth -= 1;
                    }
                }
                if saw_brace && depth <= 0 {
                    i += 1;
                    break;
                }
                if !saw_brace && code.contains(';') {
                    i += 1;
                    break;
                }
                i += 1;
            }
            continue;
        }
        out.push(lines[i]);
        i += 1;
    }
    out.join("\n")
}

fn is_upper_env_ident(value: &str) -> bool {
    value.len() >= 4
        && !value.ends_with('_')
        && value.bytes().next().is_some_and(|b| b.is_ascii_uppercase())
        && value
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
}

fn looks_like_secret_var(name: &str) -> bool {
    const RECOVERY_EXCLUSIONS: &[&str] = &[
        "OPEN_COMPLIANCE_API_TOKEN_DEFAULT_DAYS",
        "OPEN_COMPLIANCE_API_TOKEN_MAX_DAYS",
        "OPEN_COMPLIANCE_API_TOKEN_REQUESTS_PER_MINUTE",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MAX_AGE_DAYS",
        "OPEN_COMPLIANCE_AWS_PASSWORD_MINIMUM_LENGTH",
        "OPEN_COMPLIANCE_AWS_PASSWORD_REUSE_PREVENTION",
        "OPEN_COMPLIANCE_NEW_ENCRYPTION_SECRET_FILE",
    ];
    if RECOVERY_EXCLUSIONS.contains(&name) {
        return false;
    }
    name == "DATABASE_URL"
        || name == "DATABASE_URL_FILE"
        || name.contains("SECRET")
        || name.contains("PASSWORD")
        || name.contains("PRIVATE_KEY")
        || name.contains("SIGNING_KEY")
        || name.contains("API_KEY")
        || name.contains("APP_KEY")
        || name.contains("TOKEN")
        || name.contains("CREDENTIAL")
        || name.contains("CERTIFICATE")
        || name.contains("EXTERNAL_ID")
        || name.contains("TLS_KEY")
        || name.contains("TLS_CERT")
        || name.ends_with("_PAT_FILE")
        || name.ends_with("_ADMIN_KEY_FILE")
        || name.ends_with("_CA_FILE")
        || name.contains("ACCESS_KEY")
        || name.ends_with("_USERNAME_FILE")
}

fn extract_quoted_literals(code: &str) -> Vec<String> {
    let mut literals = Vec::new();
    let bytes = code.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'"' {
            i += 1;
            let start = i;
            let mut escaped = false;
            while i < bytes.len() {
                if escaped {
                    escaped = false;
                } else if bytes[i] == b'\\' {
                    escaped = true;
                } else if bytes[i] == b'"' {
                    break;
                }
                i += 1;
            }
            if i < bytes.len() {
                literals.push(code[start..i].to_owned());
            }
        }
        i += 1;
    }
    literals
}

fn scan_rust_source_for_secrets(source: &str, out: &mut BTreeSet<String>) {
    let stripped = strip_cfg_test_items(source);
    let no_comments: String = stripped
        .lines()
        .filter(|line| !line.trim_start().starts_with("//"))
        .collect::<Vec<_>>()
        .join("\n");

    let literals = extract_quoted_literals(&no_comments);
    let mut prefixes = BTreeSet::new();

    for lit in &literals {
        if (lit.starts_with("OPEN_COMPLIANCE_")
            || lit == "DATABASE_URL"
            || lit == "DATABASE_URL_FILE"
            || lit == "GOOGLE_APPLICATION_CREDENTIALS"
            || lit.starts_with("DRATA_"))
            && is_upper_env_ident(lit)
            && looks_like_secret_var(lit)
        {
            out.insert(lit.clone());
        }
        if lit.starts_with("OPEN_COMPLIANCE_") && lit.ends_with('_') {
            prefixes.insert(lit.clone());
        }
        if let Some(prefix) = lit.strip_suffix("{key}")
            && prefix.starts_with("OPEN_COMPLIANCE_")
            && prefix.ends_with('_')
        {
            prefixes.insert(prefix.to_owned());
        }
    }

    for prefix in &prefixes {
        for lit in &literals {
            if !lit.starts_with("OPEN_COMPLIANCE_") && is_upper_env_ident(lit) {
                let is_secret_suffix = matches!(
                    lit.as_str(),
                    "CREDENTIALS_FILE"
                        | "SECRET_FILE"
                        | "TOKEN_FILE"
                        | "PASSWORD_FILE"
                        | "CERTIFICATE_FILE"
                        | "PRIVATE_KEY"
                        | "PRIVATE_KEY_FILE"
                        | "APP_KEY_FILE"
                ) || lit.ends_with("_SECRET")
                    || lit.ends_with("_SECRET_FILE")
                    || lit.ends_with("_TOKEN")
                    || lit.ends_with("_TOKEN_FILE")
                    || lit.ends_with("_PRIVATE_KEY")
                    || lit.ends_with("_PRIVATE_KEY_FILE")
                    || lit.ends_with("_PASSWORD_FILE")
                    || lit.ends_with("_CERTIFICATE_FILE")
                    || lit.ends_with("_CREDENTIALS_FILE")
                    || lit.ends_with("_APP_KEY_FILE");
                if is_secret_suffix {
                    let full = format!("{prefix}{lit}");
                    if looks_like_secret_var(&full) {
                        out.insert(full);
                    }
                }
            }
        }
    }
}

fn walk_rs_files(dir: &Path, root: &Path, out: &mut BTreeSet<String>) {
    for entry in fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        let rel = path.strip_prefix(root).unwrap();
        let rel_str = rel.to_string_lossy();
        if rel_str.contains("/tests/")
            || rel_str.ends_with("/tests")
            || rel_str.ends_with("tests.rs")
            || rel_str.ends_with("_tests.rs")
            || rel_str.contains("route_guard_app/presets")
            || rel_str.contains("test_support")
        {
            continue;
        }
        if path.is_dir() {
            walk_rs_files(&path, root, out);
        } else if path.extension().is_some_and(|ext| ext == "rs") {
            let text = fs::read_to_string(&path).unwrap();
            scan_rust_source_for_secrets(&text, out);
        }
    }
}

fn parse_script_secret_manifest(script_text: &str) -> BTreeSet<String> {
    // Support both the unified BEGIN_SECRET_ENV_MANIFEST block and any legacy SECRET_ENV_NAMES set
    // so break-checks reverting the manifest still fail at the coverage/placeholder assertions.
    if let (Some(start), Some(end)) = (
        script_text.find("# BEGIN_SECRET_ENV_MANIFEST"),
        script_text.find("# END_SECRET_ENV_MANIFEST"),
    ) {
        let block = &script_text[start..end];
        let mut names = BTreeSet::new();
        for line in block.lines() {
            let trimmed = line.trim();
            if is_upper_env_ident(trimmed) {
                names.insert(trimmed.to_owned());
            }
        }
        return names;
    }

    let mut names = BTreeSet::new();
    if let Some(pos) = script_text.find("SECRET_ENV_NAMES = {") {
        let rest = &script_text[pos..];
        if let Some(close) = rest.find('}') {
            for lit in extract_quoted_literals(&rest[..close]) {
                if is_upper_env_ident(&lit) {
                    names.insert(lit);
                }
            }
        }
    }
    names
}

#[test]
fn secret_manifest_matches_all_api_code_secrets_without_placeholders() {
    // Self-check: prove the scanner catches a newly added API secret variable.
    let mut synthetic = BTreeSet::new();
    scan_rust_source_for_secrets(
        r#"const NEW_SECRET: &str = "OPEN_COMPLIANCE_NEW_PROVIDER_API_SECRET";"#,
        &mut synthetic,
    );
    assert!(
        synthetic.contains("OPEN_COMPLIANCE_NEW_PROVIDER_API_SECRET"),
        "scanner must detect newly added API secret variables"
    );

    let root = repo_root();
    let api_root = root.join("apps/api");
    let mut api_secrets = BTreeSet::new();
    walk_rs_files(&api_root.join("src"), &api_root, &mut api_secrets);
    walk_rs_files(&api_root.join("crates"), &api_root, &mut api_secrets);

    assert!(
        !api_secrets.is_empty(),
        "expected API code scan to find secret environment variables"
    );

    let script_text = fs::read_to_string(recovery_script()).unwrap();
    let manifest_names = parse_script_secret_manifest(&script_text);
    assert!(
        !manifest_names.is_empty(),
        "could not extract secret manifest from scripts/workspace-recovery.sh"
    );

    // Every secret read in apps/api must appear in the recovery script's manifest.
    let missing_from_manifest: Vec<&String> = api_secrets
        .iter()
        .filter(|name| !manifest_names.contains(*name))
        .collect();
    assert!(
        missing_from_manifest.is_empty(),
        "scripts/workspace-recovery.sh secret manifest is missing API secret variables: {missing_from_manifest:?}"
    );

    // AWS SDK default-chain credential variables read via aws_config::defaults in
    // apps/api/crates/aws/src/aws_connector/sdk.rs.
    let aws_sdk_secrets: BTreeSet<String> = [
        "AWS_CONTAINER_AUTHORIZATION_TOKEN",
        "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
        "AWS_SHARED_CREDENTIALS_FILE",
        "AWS_WEB_IDENTITY_TOKEN_FILE",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();

    for aws_var in &aws_sdk_secrets {
        assert!(
            manifest_names.contains(aws_var),
            "scripts/workspace-recovery.sh secret manifest is missing AWS SDK secret variable {aws_var}"
        );
    }

    // No nonexistent hand-picked placeholder names may remain in the manifest.
    let unknown_placeholders: Vec<&String> = manifest_names
        .iter()
        .filter(|name| !api_secrets.contains(*name) && !aws_sdk_secrets.contains(*name))
        .collect();
    assert!(
        unknown_placeholders.is_empty(),
        "scripts/workspace-recovery.sh secret manifest contains nonexistent placeholder variables: {unknown_placeholders:?}"
    );
}

#[test]
fn secret_manifest_reports_unmounted_files_missing_and_resolves_bind_mounted_dirs() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_host_pg(&bin_dir);
    install_stub_docker(&bin_dir);
    let path_env = prepend_path(&bin_dir);

    // Part A: Direct mode records all real API + AWS secret env vars (names only, never values).
    let url_file = temp.path().join("direct-db-url");
    write_file_mode(
        &url_file,
        b"postgres://user:pass@127.0.0.1:5432/app\n",
        0o600,
    );
    let slack_token_file = temp.path().join("slack.token");
    let azure_cert_file = temp.path().join("azure.pem");
    write_file_mode(&slack_token_file, b"xoxp-secret-slack-value", 0o600);
    write_file_mode(&azure_cert_file, b"azure-secret-cert-value", 0o600);

    let direct_backup = temp.path().join("direct-backup");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            direct_backup.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
            (
                "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
                slack_token_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
                azure_cert_file.to_str().unwrap(),
            ),
            (
                "OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN",
                "draft-model-secret-sentinel",
            ),
            ("OPEN_COMPLIANCE_AWS_EXTERNAL_ID", "aws-ext-id-sentinel"),
            ("DATABASE_URL", "postgres://inline:inline-pw@db:5432/app"),
            ("AWS_SECRET_ACCESS_KEY", "aws-secret-access-sentinel"),
            ("AWS_SESSION_TOKEN", "aws-session-token-sentinel"),
        ],
    );
    assert_eq!(
        code, 0,
        "direct backup failed.\nstdout: {stdout}\nstderr: {stderr}"
    );
    let manifest_text = fs::read_to_string(direct_backup.join("manifest")).unwrap();
    for secret_val in [
        "xoxp-secret-slack-value",
        "azure-secret-cert-value",
        "draft-model-secret-sentinel",
        "aws-ext-id-sentinel",
        "inline-pw",
        "aws-secret-access-sentinel",
        "aws-session-token-sentinel",
    ] {
        assert!(
            !manifest_text.contains(secret_val),
            "manifest leaked secret value `{secret_val}`"
        );
    }
    let manifest: Value = serde_json::from_str(&manifest_text).unwrap();
    let names: BTreeSet<&str> = manifest["secretReferences"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|entry| entry["kind"] == "env")
        .filter_map(|entry| entry["name"].as_str())
        .collect();
    for expected in [
        "OPEN_COMPLIANCE_SLACK_TOKEN_FILE",
        "OPEN_COMPLIANCE_AZURE_CLIENT_CERTIFICATE_FILE",
        "OPEN_COMPLIANCE_DRAFT_MODEL_TOKEN",
        "OPEN_COMPLIANCE_AWS_EXTERNAL_ID",
        "DATABASE_URL",
        "AWS_SECRET_ACCESS_KEY",
        "AWS_SESSION_TOKEN",
    ] {
        assert!(
            names.contains(expected),
            "direct backup manifest omitted `{expected}`; got {names:?}"
        );
    }

    // Part B: Compose restore resolves files inside a bind-mounted secret directory AND reports
    // unmounted *_FILE paths as missing (fail safe, never True).
    let host_secrets_dir = temp.path().join("host-connector-secrets");
    write_file_mode(&host_secrets_dir.join("slack.token"), b"slack-tok\n", 0o600);
    write_file_mode(&host_secrets_dir.join("gh-rotated.pem"), b"gh-pem\n", 0o600);

    let compose_url_file = temp.path().join("compose-db-url");
    write_file_mode(
        &compose_url_file,
        b"postgres://extuser:extpass@db.external.example:5432/app\n",
        0o600,
    );

    let compose_json = temp.path().join("compose-target.json");
    let target_model = json!({
        "services": {
            "app": {
                "environment": {
                    "DATABASE_URL_FILE": "/run/secrets/open_compliance_database_url",
                    "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY": "/run/connector-secrets",
                    "OPEN_COMPLIANCE_SLACK_TOKEN_FILE": "/run/connector-secrets/slack.token",
                    "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE": "/unmounted/okta.pem"
                },
                "secrets": ["open_compliance_database_url"],
                "volumes": [
                    {
                        "type": "bind",
                        "source": host_secrets_dir.to_str().unwrap(),
                        "target": "/run/connector-secrets",
                        "read_only": true
                    }
                ]
            }
        },
        "secrets": {
            "open_compliance_database_url": {
                "file": compose_url_file.to_str().unwrap()
            }
        },
        "networks": {}
    });
    fs::write(&compose_json, serde_json::to_string(&target_model).unwrap()).unwrap();

    // Build a backup whose manifest references both mounted and unmounted secret files.
    let restore_src = temp.path().join("compose-restore-src");
    fs::create_dir_all(&restore_src).unwrap();
    let dump_bytes = b"STUB_PG_DUMP_BYTES";
    fs::write(restore_src.join("database.dump"), dump_bytes).unwrap();
    let restore_manifest = json!({
        "format": "open-compliance-postgres-v3",
        "storageMode": "inline",
        "databaseDigest": sha256_bytes(dump_bytes),
        "backupTakenAt": "2026-12-07T00:00:00Z",
        "secretReferences": [
            {"kind": "env", "name": "OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY"},
            {"kind": "env", "name": "OPEN_COMPLIANCE_SLACK_TOKEN_FILE"},
            {"kind": "env", "name": "OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE"},
            {"kind": "connector_inventory", "provider": "github", "name": "gh-rotated.pem"},
            {"kind": "connector_inventory", "provider": "okta", "name": "missing-okta.pem"}
        ]
    });
    fs::write(
        restore_src.join("manifest"),
        serde_json::to_string_pretty(&restore_manifest).unwrap(),
    )
    .unwrap();

    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "restore",
            restore_src.to_str().unwrap(),
            "-p",
            "compose-secret-check",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_COMPOSE_JSON", compose_json.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "160004"),
        ],
    );
    assert_eq!(
        code, 0,
        "stubbed Compose restore failed.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stdout.contains("Missing secret reference: env:OPEN_COMPLIANCE_OKTA_PRIVATE_KEY_FILE"),
        "unmounted *_FILE path must fail safe and be reported missing.\nstdout: {stdout}"
    );
    assert!(
        stdout.contains("Missing secret reference: connector_inventory:okta:missing-okta.pem"),
        "missing file inside bind-mounted secret directory must be reported missing.\nstdout: {stdout}"
    );
    assert!(
        !stdout.contains("Missing secret reference: env:OPEN_COMPLIANCE_SLACK_TOKEN_FILE"),
        "file inside bind-mounted secret directory should resolve as present.\nstdout: {stdout}"
    );
    assert!(
        !stdout
            .contains("Missing secret reference: env:OPEN_COMPLIANCE_CONNECTOR_SECRET_DIRECTORY"),
        "mounted connector secret directory should resolve as present.\nstdout: {stdout}"
    );
    assert!(
        !stdout.contains("Missing secret reference: connector_inventory:github:gh-rotated.pem"),
        "relative file inside bind-mounted secret directory should resolve as present.\nstdout: {stdout}"
    );
}

// ---------------------------------------------------------------------------
// 318-11 (P2) & Decision 2: Compose secret permissions for UID 10001 + script checks
// ---------------------------------------------------------------------------

#[test]
fn compose_recovery_test_scripts_make_secret_files_readable_by_container_uid_10001() {
    let root = repo_root();
    let dockerfile = fs::read_to_string(root.join("Dockerfile")).unwrap();
    assert!(
        dockerfile.contains("USER 10001:10001"),
        "Dockerfile expected to run app container as non-root UID 10001"
    );

    let check_py = r#"
import ast
import re
import sys
from pathlib import Path

scripts = sys.argv[1:]
for rel in scripts:
    text = Path(rel).read_text(encoding="utf-8")
    m = re.search(r"<<'PY'\n(.*?)\nPY\s*$", text, re.S)
    assert m, f"Missing embedded Python body in {rel}"
    tree = ast.parse(m.group(1), filename=rel)

    secret_chmods = {}
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "chmod"
            and isinstance(node.func.value, ast.Name)
            and node.args
            and isinstance(node.args[0], ast.Constant)
            and isinstance(node.args[0].value, int)
        ):
            var = node.func.value.id
            mode = node.args[0].value
            if var in ("ext_url_file", "synth_webhook_secret", "encryption_secret_file"):
                secret_chmods.setdefault(var, []).append(mode)

    assert "ext_url_file" in secret_chmods, f"{rel} did not chmod ext_url_file"
    if Path(rel).name == "test-separated-evidence-recovery.sh":
        assert "encryption_secret_file" in secret_chmods, (
            f"{rel} did not chmod encryption_secret_file"
        )
    for var, modes in secret_chmods.items():
        for mode in modes:
            assert (mode & 0o004) != 0, (
                f"{rel}: {var}.chmod({oct(mode)}) is not readable by container UID 10001"
            )
            assert (mode & 0o022) == 0, (
                f"{rel}: {var}.chmod({oct(mode)}) must not be group/world writable"
            )
"#;

    let script_a = root.join("scripts/test-workspace-recovery.sh");
    let script_b = root.join("scripts/test-separated-evidence-recovery.sh");

    for script in [&script_a, &script_b] {
        let syntax = Command::new("sh").arg("-n").arg(script).output().unwrap();
        assert!(
            syntax.status.success(),
            "sh -n failed for {}: {}",
            script.display(),
            String::from_utf8_lossy(&syntax.stderr)
        );
    }

    let output = Command::new("python3")
        .arg("-c")
        .arg(check_py)
        .arg(&script_a)
        .arg(&script_b)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Compose secret file permission audit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );

    // Decision 2: verify test-workspace-recovery.sh includes the synthetic-source zero-requests phase.
    let recovery_test_text = fs::read_to_string(&script_a).unwrap();
    assert!(
        recovery_test_text.contains("synthetic_source")
            && recovery_test_text.contains("requests.log")
            && recovery_test_text.contains("collection_paused"),
        "scripts/test-workspace-recovery.sh must include the synthetic-source zero-requests Compose phase"
    );
}

#[test]
fn compose_recovery_test_scripts_remove_anonymous_volumes_and_handle_signals() {
    let root = repo_root();
    let script_a = root.join("scripts/test-workspace-recovery.sh");
    let script_b = root.join("scripts/test-separated-evidence-recovery.sh");

    let check_py = r#"
import ast
import re
import sys
from pathlib import Path


def signal_attr_name(node):
    if (
        isinstance(node, ast.Attribute)
        and isinstance(node.value, ast.Name)
        and node.value.id == "signal"
    ):
        return node.attr
    return None


def signal_names_in_collection(node):
    if not isinstance(node, (ast.Tuple, ast.List, ast.Set)):
        return set()
    names = set()
    for elt in node.elts:
        name = signal_attr_name(elt)
        if name is not None:
            names.add(name)
    return names


def is_signal_register_call(node):
    return (
        isinstance(node, ast.Call)
        and isinstance(node.func, ast.Attribute)
        and isinstance(node.func.value, ast.Name)
        and node.func.value.id == "signal"
        and node.func.attr == "signal"
        and bool(node.args)
    )


for rel in sys.argv[1:]:
    text = Path(rel).read_text(encoding="utf-8")
    m = re.search(r"<<'PY'\n(.*?)\nPY\s*$", text, re.S)
    assert m, f"Missing embedded Python body in {rel}"
    tree = ast.parse(m.group(1), filename=rel)

    docker_rm_calls = []
    for node in ast.walk(tree):
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and isinstance(node.func.value, ast.Name)
            and node.func.value.id == "subprocess"
            and node.func.attr == "run"
            and node.args
            and isinstance(node.args[0], (ast.List, ast.Tuple))
        ):
            str_args = [
                elt.value
                for elt in node.args[0].elts
                if isinstance(elt, ast.Constant) and isinstance(elt.value, str)
            ]
            if len(str_args) >= 2 and str_args[0] == "docker" and str_args[1] == "rm":
                docker_rm_calls.append(str_args)

    assert docker_rm_calls, f"{rel} has no subprocess.run(['docker', 'rm', ...]) call"
    for args in docker_rm_calls:
        assert "-v" in args or "--volumes" in args, (
            f"{rel}: docker rm call omits -v/--volumes: {args!r}"
        )

    if Path(rel).name == "test-separated-evidence-recovery.sh":
        assigned_signals = {}
        for node in ast.walk(tree):
            if isinstance(node, ast.Assign):
                names = signal_names_in_collection(node.value)
                if names:
                    for target in node.targets:
                        if isinstance(target, ast.Name):
                            assigned_signals[target.id] = names

        registered_signals = set()
        for node in ast.walk(tree):
            if is_signal_register_call(node):
                direct = signal_attr_name(node.args[0])
                if direct is not None:
                    registered_signals.add(direct)
            elif isinstance(node, ast.For) and isinstance(node.target, ast.Name):
                iter_signals = signal_names_in_collection(node.iter)
                if not iter_signals and isinstance(node.iter, ast.Name):
                    iter_signals = assigned_signals.get(node.iter.id, set())
                if iter_signals:
                    for stmt in node.body:
                        for inner in ast.walk(stmt):
                            if (
                                is_signal_register_call(inner)
                                and isinstance(inner.args[0], ast.Name)
                                and inner.args[0].id == node.target.id
                            ):
                                registered_signals.update(iter_signals)

        for required_sig in ("SIGTERM", "SIGHUP"):
            assert required_sig in registered_signals, (
                f"{rel} did not register signal.signal for signal.{required_sig}"
            )

        for node in ast.walk(tree):
            if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                assert node.name != "without_person_status", (
                    f"{rel} must not define without_person_status"
                )
            elif isinstance(node, ast.Name):
                assert node.id != "without_person_status", (
                    f"{rel} must not reference without_person_status"
                )
"#;

    let output = Command::new("python3")
        .arg("-c")
        .arg(check_py)
        .arg(&script_a)
        .arg(&script_b)
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "Compose recovery script cleanup/signal audit failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

// ---------------------------------------------------------------------------
// 318-17 (P3): Direct-mode restore_direct_evidence parity with EvidenceStore::restore
// ---------------------------------------------------------------------------

fn build_tar_bytes(entries: &[(&str, &[u8], tar::EntryType)]) -> Vec<u8> {
    let mut builder = tar::Builder::new(Vec::new());
    for (name, bytes, kind) in entries {
        let mut header = tar::Header::new_ustar();
        header.set_path(name).unwrap();
        header.set_entry_type(*kind);
        header.set_mode(0o600);
        header.set_size(if *kind == tar::EntryType::Regular {
            bytes.len() as u64
        } else {
            0
        });
        if *kind == tar::EntryType::Symlink {
            header.set_link_name("/etc/passwd").unwrap();
        }
        header.set_cksum();
        if *kind == tar::EntryType::Regular {
            builder.append(&header, *bytes).unwrap();
        } else {
            builder.append(&header, &[][..]).unwrap();
        }
    }
    builder.into_inner().unwrap()
}

fn write_external_backup_fixture(dir: &Path, tar_bytes: &[u8]) {
    fs::create_dir_all(dir).unwrap();
    let dump_bytes = b"STUB_PG_DUMP_BYTES";
    fs::write(dir.join("database.dump"), dump_bytes).unwrap();
    fs::write(dir.join("evidence.tar"), tar_bytes).unwrap();
    let manifest = json!({
        "format": "open-compliance-postgres-v3",
        "storageMode": "external",
        "databaseDigest": sha256_bytes(dump_bytes),
        "evidenceDigest": sha256_bytes(tar_bytes),
        "backupTakenAt": "2026-12-07T00:00:00Z",
        "secretReferences": []
    });
    fs::write(
        dir.join("manifest"),
        serde_json::to_string_pretty(&manifest).unwrap(),
    )
    .unwrap();
}

#[test]
fn direct_evidence_restore_enforces_0700_rejects_bad_tar_and_stages_atomically() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_host_pg(&bin_dir);
    let path_env = prepend_path(&bin_dir);

    let url_file = temp.path().join("db-url");
    write_file_mode(
        &url_file,
        b"postgres://user:pass@127.0.0.1:5432/app\n",
        0o600,
    );

    // 1. Existing 0o755 --evidence-dir is tightened to 0o700 so EvidenceStore::open succeeds.
    let valid_bytes = b"synthetic-evidence-payload";
    let valid_digest = sha256_bytes(valid_bytes);
    let valid_tar = build_tar_bytes(&[(&valid_digest, valid_bytes, tar::EntryType::Regular)]);
    let valid_backup = temp.path().join("backup-valid");
    write_external_backup_fixture(&valid_backup, &valid_tar);

    let wide_ev_dir = temp.path().join("ev-wide-0755");
    fs::create_dir_all(&wide_ev_dir).unwrap();
    fs::set_permissions(&wide_ev_dir, fs::Permissions::from_mode(0o755)).unwrap();

    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "restore",
            valid_backup.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
            "--evidence-dir",
            wide_ev_dir.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_eq!(
        code, 0,
        "valid direct evidence restore failed.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert_eq!(
        fs::metadata(&wide_ev_dir).unwrap().permissions().mode() & 0o777,
        0o700,
        "restore_direct_evidence must enforce 0700 permissions on existing --evidence-dir"
    );
    assert_eq!(
        fs::metadata(wide_ev_dir.join("objects"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700,
        "objects/ must have 0700 permissions"
    );
    // EvidenceStore::open validates private directory permissions (matching verify-recovery).
    let store = EvidenceStore::open(wide_ev_dir.clone()).unwrap();
    let rt = tokio::runtime::Runtime::new().unwrap();
    assert_eq!(rt.block_on(store.read(&valid_digest)).unwrap(), valid_bytes);

    // 2. Non-regular tar entry (symlink) is rejected and leaves objects/ absent.
    let symlink_tar = build_tar_bytes(&[(&valid_digest, b"", tar::EntryType::Symlink)]);
    let symlink_backup = temp.path().join("backup-symlink");
    write_external_backup_fixture(&symlink_backup, &symlink_tar);
    let symlink_ev_dir = temp.path().join("ev-symlink");
    let (code, _, stderr) = run_recovery_with_path(
        &[
            "restore",
            symlink_backup.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
            "--evidence-dir",
            symlink_ev_dir.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "symlink entry in evidence.tar must be rejected.\nstderr: {stderr}"
    );
    assert!(
        !symlink_ev_dir.join("objects").exists(),
        "rejected symlink archive must not create objects/"
    );

    // 3. Oversized tar entry (> 8 MiB MAX_OBJECT_BYTES) is rejected and leaves objects/ absent.
    let oversized_bytes = vec![b'A'; MAX_OBJECT_BYTES + 1];
    let oversized_digest = sha256_bytes(&oversized_bytes);
    let oversized_tar =
        build_tar_bytes(&[(&oversized_digest, &oversized_bytes, tar::EntryType::Regular)]);
    let oversized_backup = temp.path().join("backup-oversized");
    write_external_backup_fixture(&oversized_backup, &oversized_tar);
    let oversized_ev_dir = temp.path().join("ev-oversized");
    let (code, _, stderr) = run_recovery_with_path(
        &[
            "restore",
            oversized_backup.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
            "--evidence-dir",
            oversized_ev_dir.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "oversized (> 8 MiB) evidence entry must be rejected.\nstderr: {stderr}"
    );
    assert!(
        !oversized_ev_dir.join("objects").exists(),
        "rejected oversized archive must not create objects/"
    );

    // 4. Atomic staging: 1st object valid, 2nd object SHA-256 mismatch -> fails and leaves NO
    // stranded 1st object in objects/ and no leftover staging directories.
    let bad_name = sha256_bytes(b"expected-content-for-second-entry");
    let corrupted_tar = build_tar_bytes(&[
        (&valid_digest, valid_bytes, tar::EntryType::Regular),
        (&bad_name, b"tampered-second-entry", tar::EntryType::Regular),
    ]);
    let corrupted_backup = temp.path().join("backup-atomic");
    write_external_backup_fixture(&corrupted_backup, &corrupted_tar);
    let atomic_ev_dir = temp.path().join("ev-atomic");
    let (code, _, stderr) = run_recovery_with_path(
        &[
            "restore",
            corrupted_backup.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
            "--evidence-dir",
            atomic_ev_dir.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "archive with corrupted second entry must fail.\nstderr: {stderr}"
    );
    assert!(
        !atomic_ev_dir.join("objects").exists(),
        "failed mid-archive restore must not strand first object in objects/"
    );
    if atomic_ev_dir.exists() {
        let leftover: Vec<_> = fs::read_dir(&atomic_ev_dir).unwrap().collect();
        assert!(
            leftover.is_empty(),
            "failed restore must clean up staging directories: {leftover:?}"
        );
    }
}

// ---------------------------------------------------------------------------
// 318-18 (P3): Mount sslrootcert / sslcert / sslkey in pg_docker_exec & host mode
// ---------------------------------------------------------------------------

#[test]
fn compose_external_pg_mounts_tls_files_in_docker_and_rewrites_for_host_client() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_docker(&bin_dir);
    install_stub_host_pg(&bin_dir);
    let path_env = prepend_path(&bin_dir);

    let host_ca = temp.path().join("host-pg-ca.pem");
    let host_tls_dir = temp.path().join("host-pg-tls");
    let host_cert = host_tls_dir.join("client.crt");
    let host_key = host_tls_dir.join("client.key");
    write_file_mode(&host_ca, b"-----BEGIN CERTIFICATE-----\n", 0o644);
    write_file_mode(&host_cert, b"-----BEGIN CERTIFICATE-----\n", 0o644);
    write_file_mode(&host_key, b"-----BEGIN PRIVATE KEY-----\n", 0o600);

    // Case A: non-loopback external PG host -> docker_postgres mounts TLS files read-only.
    let remote_url_file = temp.path().join("remote-url");
    write_file_mode(
        &remote_url_file,
        b"postgres://extuser:extpass@db.external.example:5432/app?sslmode=verify-full&sslrootcert=/run/secrets/pg_ca.pem&sslcert=/etc/pg-tls/client.crt&sslkey=/etc/pg-tls/client.key\n",
        0o600,
    );
    let compose_remote = temp.path().join("compose-remote.json");
    let remote_model = json!({
        "services": {
            "app": {
                "environment": {
                    "DATABASE_URL_FILE": "/run/secrets/open_compliance_database_url"
                },
                "secrets": [
                    "open_compliance_database_url",
                    {"source": "pg_ca", "target": "/run/secrets/pg_ca.pem"}
                ],
                "volumes": [
                    {
                        "type": "bind",
                        "source": host_tls_dir.to_str().unwrap(),
                        "target": "/etc/pg-tls",
                        "read_only": true
                    }
                ]
            }
        },
        "secrets": {
            "open_compliance_database_url": {"file": remote_url_file.to_str().unwrap()},
            "pg_ca": {"file": host_ca.to_str().unwrap()}
        },
        "networks": {}
    });
    fs::write(
        &compose_remote,
        serde_json::to_string(&remote_model).unwrap(),
    )
    .unwrap();

    let docker_log = temp.path().join("docker-tls.log");
    let docker_svc_log = temp.path().join("docker-pg-service.conf");
    let backup_remote = temp.path().join("backup-tls-remote");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_remote.to_str().unwrap(),
            "-p",
            "tls-remote",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_DOCKER_LOG", docker_log.to_str().unwrap()),
            ("STUB_DOCKER_SERVICE_LOG", docker_svc_log.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_remote.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "160004"),
        ],
    );
    assert_eq!(
        code, 0,
        "TLS remote Compose backup failed.\nstdout: {stdout}\nstderr: {stderr}"
    );

    let runs = read_docker_runs(&docker_log);
    assert!(!runs.is_empty(), "expected docker run calls");
    let expected_mounts = [
        format!("{}:/run/secrets/pg_ca.pem:ro", host_ca.display()),
        format!("{}:/etc/pg-tls/client.crt:ro", host_cert.display()),
        format!("{}:/etc/pg-tls/client.key:ro", host_key.display()),
    ];
    for run_args in &runs {
        for mount in &expected_mounts {
            assert!(
                run_args.iter().any(|arg| arg == mount),
                "pg_docker_exec missing read-only TLS mount `{mount}` in {run_args:?}"
            );
        }
    }
    let docker_svc = fs::read_to_string(&docker_svc_log).unwrap();
    assert!(docker_svc.contains("sslrootcert=/run/secrets/pg_ca.pem"));
    assert!(docker_svc.contains("sslcert=/etc/pg-tls/client.crt"));
    assert!(docker_svc.contains("sslkey=/etc/pg-tls/client.key"));

    // Case B: loopback external PG host -> host client rewrites TLS paths to host paths.
    let loopback_url_file = temp.path().join("loopback-url");
    write_file_mode(
        &loopback_url_file,
        b"postgres://extuser:extpass@127.0.0.1:5432/app?sslmode=verify-full&sslrootcert=/run/secrets/pg_ca.pem&sslcert=/etc/pg-tls/client.crt&sslkey=/etc/pg-tls/client.key\n",
        0o600,
    );
    let compose_loopback = temp.path().join("compose-loopback.json");
    let loopback_model = json!({
        "services": {
            "app": {
                "environment": {
                    "DATABASE_URL_FILE": "/run/secrets/open_compliance_database_url"
                },
                "secrets": [
                    "open_compliance_database_url",
                    {"source": "pg_ca", "target": "/run/secrets/pg_ca.pem"}
                ],
                "volumes": [
                    {
                        "type": "bind",
                        "source": host_tls_dir.to_str().unwrap(),
                        "target": "/etc/pg-tls",
                        "read_only": true
                    }
                ]
            }
        },
        "secrets": {
            "open_compliance_database_url": {"file": loopback_url_file.to_str().unwrap()},
            "pg_ca": {"file": host_ca.to_str().unwrap()}
        },
        "networks": {}
    });
    fs::write(
        &compose_loopback,
        serde_json::to_string(&loopback_model).unwrap(),
    )
    .unwrap();

    let host_svc_log = temp.path().join("host-pg-service.conf");
    let backup_loopback = temp.path().join("backup-tls-loopback");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_loopback.to_str().unwrap(),
            "-p",
            "tls-loopback",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_HOST_SERVICE_LOG", host_svc_log.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_loopback.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "160004"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_eq!(
        code, 0,
        "TLS loopback Compose backup failed.\nstdout: {stdout}\nstderr: {stderr}"
    );
    let host_svc = fs::read_to_string(&host_svc_log).unwrap();
    assert!(
        host_svc.contains(&format!("sslrootcert={}", host_ca.display())),
        "host-client pg_service.conf did not rewrite sslrootcert to host path: {host_svc}"
    );
    assert!(
        host_svc.contains(&format!("sslcert={}", host_cert.display())),
        "host-client pg_service.conf did not rewrite sslcert to host path: {host_svc}"
    );
    assert!(
        host_svc.contains(&format!("sslkey={}", host_key.display())),
        "host-client pg_service.conf did not rewrite sslkey to host path: {host_svc}"
    );
}

// ---------------------------------------------------------------------------
// Product Owner Decision 3: External PG major version matching & clear refusal
// ---------------------------------------------------------------------------

#[test]
fn external_pg_selects_matching_major_version_and_refuses_unsupported_before_writing() {
    let temp = tempfile::tempdir().unwrap();
    let bin_dir = temp.path().join("bin");
    install_stub_docker(&bin_dir);
    install_stub_host_pg(&bin_dir);
    let path_env = prepend_path(&bin_dir);

    let url_file = temp.path().join("ext-url");
    write_file_mode(
        &url_file,
        b"postgres://extuser:extpass@db.external.example:5432/app\n",
        0o600,
    );
    let compose_json = temp.path().join("compose-version.json");
    let model = json!({
        "services": {
            "app": {
                "environment": {
                    "DATABASE_URL_FILE": "/run/secrets/open_compliance_database_url"
                },
                "secrets": ["open_compliance_database_url"]
            }
        },
        "secrets": {
            "open_compliance_database_url": {"file": url_file.to_str().unwrap()}
        },
        "networks": {}
    });
    fs::write(&compose_json, serde_json::to_string(&model).unwrap()).unwrap();

    // Case A: Compose external PG 17 selects `postgres:17-alpine` for pg_dump.
    let log_pg17 = temp.path().join("docker-pg17.log");
    let backup_pg17 = temp.path().join("backup-pg17");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_pg17.to_str().unwrap(),
            "-p",
            "pg17-test",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_DOCKER_LOG", log_pg17.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_json.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "170012"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_eq!(
        code, 0,
        "PG 17 Compose external backup failed.\nstdout: {stdout}\nstderr: {stderr}"
    );
    let runs_pg17 = read_docker_runs(&log_pg17);
    let dump_run = runs_pg17
        .iter()
        .find(|args| args.iter().any(|tok| tok == "pg_dump"))
        .expect("expected a pg_dump docker run invocation");
    assert!(
        dump_run.iter().any(|tok| tok == "postgres:17-alpine"),
        "expected postgres:17-alpine client image for PG 17 server, got: {dump_run:?}"
    );

    // Case B: Compose external unsupported PG 19 (host PG 16) refuses BEFORE writing anything.
    let log_pg19 = temp.path().join("docker-pg19.log");
    let backup_pg19 = temp.path().join("backup-pg19");
    let (code, stdout, stderr) = run_recovery_with_path(
        &[
            "backup",
            backup_pg19.to_str().unwrap(),
            "-p",
            "pg19-test",
            "-f",
            "compose.yaml",
            "-f",
            "deploy/compose/external-postgres.yaml",
        ],
        &path_env,
        &[
            ("STUB_DOCKER_LOG", log_pg19.to_str().unwrap()),
            ("STUB_COMPOSE_JSON", compose_json.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "190000"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "unsupported PG 19 server must be refused.\nstdout: {stdout}\nstderr: {stderr}"
    );
    assert!(
        stderr.contains("19") && stderr.contains("15, 16, 17, and 18"),
        "refusal diagnostic should name server major version 19 and supported versions: {stderr}"
    );
    assert!(
        !backup_pg19.exists(),
        "unsupported major version refusal must not create the backup directory"
    );
    let runs_pg19 = read_docker_runs(&log_pg19);
    assert!(
        !runs_pg19
            .iter()
            .any(|args| args.iter().any(|tok| tok == "pg_dump")),
        "pg_dump must never be invoked for an unsupported major version: {runs_pg19:?}"
    );

    // Case C: Direct mode backup refuses PG 19 when host pg_dump is PG 16, before writing anything.
    let direct_dump_log = temp.path().join("direct-pg-dump.log");
    let direct_backup_pg19 = temp.path().join("direct-backup-pg19");
    let (code, _, stderr) = run_recovery_with_path(
        &[
            "backup",
            direct_backup_pg19.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_PG_DUMP_LOG", direct_dump_log.to_str().unwrap()),
            ("STUB_SERVER_VERSION_NUM", "190000"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "direct mode must refuse PG 19 with host pg_dump 16"
    );
    assert!(
        stderr.contains("19") && stderr.contains("16"),
        "direct refusal should report server major 19 vs host major 16: {stderr}"
    );
    assert!(
        !direct_backup_pg19.exists(),
        "direct refusal must not create the backup directory"
    );
    assert!(
        !direct_dump_log.exists(),
        "pg_dump must not be invoked when host client is older than server"
    );

    // Case D: Direct mode restore refuses PG 19 with host pg_restore 16 before touching --evidence-dir.
    let ev_payload = b"evidence-untouched";
    let ev_digest = sha256_bytes(ev_payload);
    let ev_tar = build_tar_bytes(&[(&ev_digest, ev_payload, tar::EntryType::Regular)]);
    let restore_src = temp.path().join("restore-src-pg19");
    write_external_backup_fixture(&restore_src, &ev_tar);
    let untouched_ev_dir = temp.path().join("ev-untouched-pg19");
    let (code, _, stderr) = run_recovery_with_path(
        &[
            "restore",
            restore_src.to_str().unwrap(),
            "--database-url-file",
            url_file.to_str().unwrap(),
            "--evidence-dir",
            untouched_ev_dir.to_str().unwrap(),
        ],
        &path_env,
        &[
            ("STUB_SERVER_VERSION_NUM", "190000"),
            ("STUB_HOST_PG_VERSION", "16.4"),
        ],
    );
    assert_ne!(
        code, 0,
        "direct restore must refuse PG 19 with host pg_restore 16.\nstderr: {stderr}"
    );
    assert!(
        !untouched_ev_dir.exists(),
        "direct restore refusal must occur before writing anything to --evidence-dir"
    );
}

// ---------------------------------------------------------------------------
// 318-14 (P2): Atomic restore + pause transaction (live PostgreSQL)
// ---------------------------------------------------------------------------

struct ScratchDbs {
    admin_url: String,
    names: Vec<String>,
    urls: Vec<String>,
}

impl ScratchDbs {
    async fn create(labels: &[&str]) -> Self {
        let base_url = std::env::var(TEST_DATABASE).unwrap();
        let mut admin = Url::parse(&base_url).unwrap();
        admin.set_path("/postgres");
        let admin_url = admin.to_string();

        let suffix = &access::random_token().unwrap()[..14];
        let admin_pool = open_compliance_core::test_support::connect_test_pool(&admin_url).await;
        let mut names = Vec::with_capacity(labels.len());
        let mut urls = Vec::with_capacity(labels.len());
        for label in labels {
            let name = format!("oc_31814_{label}_{suffix}");
            sqlx::query(sqlx::AssertSqlSafe(format!(r#"CREATE DATABASE "{name}""#)))
                .execute(&admin_pool)
                .await
                .unwrap();
            let mut db_url = Url::parse(&base_url).unwrap();
            db_url.set_path(&format!("/{name}"));
            names.push(name);
            urls.push(db_url.to_string());
        }
        admin_pool.close().await;
        Self {
            admin_url,
            names,
            urls,
        }
    }

    async fn drop_all(self) {
        if let Ok(admin_pool) =
            open_compliance_core::test_support::connect_test_pool_result(&self.admin_url).await
        {
            for name in &self.names {
                let _ = sqlx::query(
                    "SELECT pg_terminate_backend(pid)
                     FROM pg_stat_activity
                     WHERE datname = $1 AND pid <> pg_backend_pid()",
                )
                .bind(name)
                .execute(&admin_pool)
                .await;
                let _ = sqlx::query(sqlx::AssertSqlSafe(format!(
                    r#"DROP DATABASE IF EXISTS "{name}""#
                )))
                .execute(&admin_pool)
                .await;
            }
            admin_pool.close().await;
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL and psql/pg_dump/pg_restore"]
async fn atomic_restore_pause_leaves_no_production_window_and_rolls_back_on_pause_failure() {
    let base_url = std::env::var(TEST_DATABASE).unwrap();
    let parsed_base = Url::parse(&base_url).unwrap();
    ScratchDatabase::run_with_options(
        &base_url,
        "oc_31814_src",
        4,
        |src_pool, src_options| async move {
            let mut src_parsed = parsed_base;
            src_parsed.set_path(&format!("/{}", src_options.get_database().unwrap()));
            let src_url = src_parsed.to_string();

            let dbs = ScratchDbs::create(&["dst_fail", "dst_poll", "pre_src", "pre_dst"]).await;
            let dst_fail_url = dbs.urls[0].clone();
            let dst_poll_url = dbs.urls[1].clone();
            let pre_src_url = dbs.urls[2].clone();
            let pre_dst_url = dbs.urls[3].clone();

            let result = AssertUnwindSafe(async {
                let path_env = std::env::var("PATH").unwrap_or_default();
                let temp = tempfile::tempdir().unwrap();

                // Seed source DB with full migrations, a production installation_identity row, and a
                // trigger that fails ONLY when the pause step updates mode -> 'unconfirmed'. Because
                // pg_restore loads table data before post-data CREATE TRIGGER, restore.sql loads
                // mode = 'production' and installs the trigger; pause.sql then triggers the error.
                open_compliance_migrations::MIGRATOR
                    .run(&src_pool)
                    .await
                    .unwrap();
                sqlx::query("INSERT INTO workspaces (id) VALUES ('ws-318-14')")
                    .execute(&src_pool)
                    .await
                    .unwrap();
                sqlx::query(
                    "INSERT INTO installation_identity (id, mode, updated_at)
                     VALUES (true, 'production', statement_timestamp())
                     ON CONFLICT (id) DO UPDATE SET mode = 'production', updated_at = statement_timestamp()",
                )
                .execute(&src_pool)
                .await
                .unwrap();
                sqlx::query(
                    "CREATE FUNCTION public.fail_pause_for_test() RETURNS trigger LANGUAGE plpgsql AS $$
                     BEGIN
                         IF NEW.mode = 'unconfirmed' THEN
                             RAISE EXCEPTION 'simulated pause failure';
                         END IF;
                         RETURN NEW;
                     END;
                     $$",
                )
                .execute(&src_pool)
                .await
                .unwrap();
                sqlx::query(
                    "CREATE TRIGGER test_fail_pause
                     BEFORE INSERT OR UPDATE ON public.installation_identity
                     FOR EACH ROW EXECUTE FUNCTION public.fail_pause_for_test()",
                )
                .execute(&src_pool)
                .await
                .unwrap();

                let src_url_file = temp.path().join("src-url");
                let dst_fail_url_file = temp.path().join("dst-fail-url");
                let dst_poll_url_file = temp.path().join("dst-poll-url");
                write_file_mode(&src_url_file, src_url.as_bytes(), 0o600);
                write_file_mode(&dst_fail_url_file, dst_fail_url.as_bytes(), 0o600);
                write_file_mode(&dst_poll_url_file, dst_poll_url.as_bytes(), 0o600);

                // Part A: Failed pause step rolls back the ENTIRE restore, leaving dst_fail empty.
                let backup_fail = temp.path().join("backup-fail-pause");
                let (code, stdout, stderr) = run_recovery_with_path(
                    &[
                        "backup",
                        backup_fail.to_str().unwrap(),
                        "--database-url-file",
                        src_url_file.to_str().unwrap(),
                    ],
                    &path_env,
                    &[],
                );
                assert_eq!(code, 0, "backup failed.\nstdout: {stdout}\nstderr: {stderr}");

                let (code, _, stderr) = run_recovery_with_path(
                    &[
                        "restore",
                        backup_fail.to_str().unwrap(),
                        "--database-url-file",
                        dst_fail_url_file.to_str().unwrap(),
                    ],
                    &path_env,
                    &[],
                );
                assert_ne!(code, 0, "restore must fail when pause SQL fails");
                assert!(
                    stderr.contains("simulated pause failure"),
                    "expected simulated pause failure on stderr, got: {stderr}"
                );

                let dst_fail_pool =
                    open_compliance_core::test_support::connect_test_pool(&dst_fail_url).await;
                let remaining_objects: i64 = sqlx::query_scalar(
                    "SELECT count(*) FROM pg_catalog.pg_class WHERE relnamespace = 'public'::regnamespace",
                )
                .fetch_one(&dst_fail_pool)
                .await
                .unwrap();
                dst_fail_pool.close().await;
                assert_eq!(
                    remaining_objects, 0,
                    "failed pause step must roll back the entire restore so nothing commits in production mode"
                );

                // Part B: Concurrent reader polling during a valid restore never observes mode='production'.
                sqlx::query("DROP TRIGGER test_fail_pause ON public.installation_identity")
                    .execute(&src_pool)
                    .await
                    .unwrap();
                sqlx::query("DROP FUNCTION public.fail_pause_for_test()")
                    .execute(&src_pool)
                    .await
                    .unwrap();

                let backup_clean = temp.path().join("backup-clean");
                let (code, stdout, stderr) = run_recovery_with_path(
                    &[
                        "backup",
                        backup_clean.to_str().unwrap(),
                        "--database-url-file",
                        src_url_file.to_str().unwrap(),
                    ],
                    &path_env,
                    &[],
                );
                assert_eq!(code, 0, "clean backup failed.\nstdout: {stdout}\nstderr: {stderr}");

                let stop = Arc::new(AtomicBool::new(false));
                let stop_poller = Arc::clone(&stop);
                let poll_url = dst_poll_url.clone();
                let poller = tokio::spawn(async move {
                    let pool =
                        open_compliance_core::test_support::connect_test_pool(&poll_url).await;
                    let mut saw_production = false;
                    let mut polls = 0_u64;
                    while !stop_poller.load(Ordering::Relaxed) {
                        polls += 1;
                        if let Ok(mode) = sqlx::query_scalar::<_, String>(
                            "SELECT mode FROM public.installation_identity WHERE id",
                        )
                        .fetch_one(&pool)
                        .await
                            && mode == "production"
                        {
                            saw_production = true;
                        }
                        tokio::time::sleep(Duration::from_millis(1)).await;
                    }
                    pool.close().await;
                    (polls, saw_production)
                });

                let backup_clean_str = backup_clean.to_str().unwrap().to_owned();
                let dst_poll_url_file_str = dst_poll_url_file.to_str().unwrap().to_owned();
                let path_for_restore = path_env.clone();
                let (code, stdout, stderr) = tokio::task::spawn_blocking(move || {
                    run_recovery_with_path(
                        &[
                            "restore",
                            &backup_clean_str,
                            "--database-url-file",
                            &dst_poll_url_file_str,
                        ],
                        &path_for_restore,
                        &[],
                    )
                })
                .await
                .unwrap();

                stop.store(true, Ordering::Relaxed);
                let (polls, saw_production) = poller.await.unwrap();
                assert_eq!(code, 0, "clean restore failed.\nstdout: {stdout}\nstderr: {stderr}");
                assert!(polls > 0, "expected concurrent reader to poll during restore");
                assert!(
                    !saw_production,
                    "concurrent reader observed installation_identity.mode='production' during restore"
                );

                let dst_poll_pool =
                    open_compliance_core::test_support::connect_test_pool(&dst_poll_url).await;
                let final_mode: String =
                    sqlx::query_scalar("SELECT mode FROM public.installation_identity WHERE id")
                        .fetch_one(&dst_poll_pool)
                        .await
                        .unwrap();
                dst_poll_pool.close().await;
                assert_eq!(final_mode, "unconfirmed");

                // Part C: Pre-0157 backup (no installation_identity table) atomically stages
                // public._open_compliance_pending_restore and reports unconfirmed paused state.
                let pre_src_pool =
                    open_compliance_core::test_support::connect_test_pool(&pre_src_url).await;
                sqlx::query(
                    "CREATE TABLE public._sqlx_migrations (
                         version bigint PRIMARY KEY,
                         description text NOT NULL,
                         installed_on timestamptz NOT NULL DEFAULT now(),
                         success boolean NOT NULL,
                         checksum bytea NOT NULL,
                         execution_time bigint NOT NULL
                     )",
                )
                .execute(&pre_src_pool)
                .await
                .unwrap();
                sqlx::query(
                    "INSERT INTO public._sqlx_migrations (version, description, success, checksum, execution_time)
                     VALUES (1, 'initial', true, '\\x01', 1)",
                )
                .execute(&pre_src_pool)
                .await
                .unwrap();
                pre_src_pool.close().await;

                let pre_src_file = temp.path().join("pre-src-url");
                let pre_dst_file = temp.path().join("pre-dst-url");
                write_file_mode(&pre_src_file, pre_src_url.as_bytes(), 0o600);
                write_file_mode(&pre_dst_file, pre_dst_url.as_bytes(), 0o600);

                let pre_backup = temp.path().join("pre-0157-backup");
                let (code, stdout, stderr) = run_recovery_with_path(
                    &[
                        "backup",
                        pre_backup.to_str().unwrap(),
                        "--database-url-file",
                        pre_src_file.to_str().unwrap(),
                    ],
                    &path_env,
                    &[],
                );
                assert_eq!(code, 0, "pre-0157 backup failed.\nstdout: {stdout}\nstderr: {stderr}");

                let (code, stdout, stderr) = run_recovery_with_path(
                    &[
                        "restore",
                        pre_backup.to_str().unwrap(),
                        "--database-url-file",
                        pre_dst_file.to_str().unwrap(),
                    ],
                    &path_env,
                    &[],
                );
                assert_eq!(code, 0, "pre-0157 restore failed.\nstdout: {stdout}\nstderr: {stderr}");

                let output = Command::new(env!("CARGO_BIN_EXE_open-compliance-api"))
                    .arg("instance-identity")
                    .env_clear()
                    .env("DATABASE_URL", &pre_dst_url)
                    .output()
                    .unwrap();
                assert_eq!(
                    output.status.code(),
                    Some(0),
                    "instance-identity failed on pre-0157 restore: {}",
                    String::from_utf8_lossy(&output.stderr)
                );
                let id_json: Value = serde_json::from_slice(&output.stdout).unwrap();
                assert_eq!(id_json["mode"], "unconfirmed");
                assert_eq!(id_json["collectionPaused"], true);
            })
            .catch_unwind()
            .await;

            dbs.drop_all().await;
            if let Err(payload) = result {
                std::panic::resume_unwind(payload);
            }
        },
    )
    .await;
}
