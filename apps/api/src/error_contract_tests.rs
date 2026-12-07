use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    sync::Arc,
};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{PgPool, postgres::PgPoolOptions};
use tower::ServiceExt;
use url::Url;

use crate::{
    AppState, ErrorCode,
    access::{self, AccessPolicy, Role},
    capabilities::{PRESETS, Preset},
    evidence_store::{self, EvidenceStore},
    limits,
};

const ORIGIN: &str = "http://127.0.0.1:3000";

const EXCLUDED_CONNECTOR_CRATES: [&str; 6] = [
    "aws",
    "azure",
    "entra",
    "google-cloud",
    "google-workspace",
    "slack",
];

fn walk_rs_files(dir: &Path, out: &mut Vec<PathBuf>) {
    for entry in fs::read_dir(dir).unwrap() {
        let path = entry.unwrap().path();
        if path.is_dir() {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests" {
                continue;
            }
            walk_rs_files(&path, out);
        } else if path.extension().and_then(|e| e.to_str()) == Some("rs") {
            let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
            if name == "tests.rs" || name.ends_with("_tests.rs") {
                continue;
            }
            out.push(path);
        }
    }
}

/// Returns production `(1-based line number, line)` pairs, skipping only items annotated with
/// `#[cfg(test)]` or `#[cfg(any(test, ...))]` (whether single statements like `mod tests;` or
/// brace-delimited blocks like `mod tests { ... }`).
fn non_test_lines(source: &str) -> Vec<(usize, &str)> {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum State {
        Normal,
        PendingItem,
        InBlock(usize),
    }

    fn strip_comments_and_strings(line: &str) -> String {
        let mut out = String::with_capacity(line.len());
        let bytes = line.as_bytes();
        let mut i = 0;
        let mut in_string = false;
        while i < bytes.len() {
            if in_string {
                if bytes[i] == b'\\' {
                    i += 2;
                    continue;
                }
                if bytes[i] == b'"' {
                    in_string = false;
                }
                i += 1;
                continue;
            }
            if bytes[i] == b'/' && i + 1 < bytes.len() && bytes[i + 1] == b'/' {
                break;
            }
            if bytes[i] == b'"' {
                in_string = true;
                i += 1;
                continue;
            }
            if bytes[i] == b'\'' && i + 2 < bytes.len() && bytes[i + 2] == b'\'' {
                i += 3;
                continue;
            }
            if bytes[i] == b'\''
                && i + 3 < bytes.len()
                && bytes[i + 1] == b'\\'
                && bytes[i + 3] == b'\''
            {
                i += 4;
                continue;
            }
            out.push(bytes[i] as char);
            i += 1;
        }
        out
    }

    let mut out = Vec::new();
    let mut state = State::Normal;
    for (idx, line) in source.lines().enumerate() {
        let trimmed = line.trim();
        match state {
            State::Normal => {
                if trimmed.starts_with("#[cfg(test)]") || trimmed.starts_with("#[cfg(any(test,") {
                    state = State::PendingItem;
                } else {
                    out.push((idx + 1, line));
                }
            }
            State::PendingItem => {
                if trimmed.is_empty() || trimmed.starts_with("#[") || trimmed.starts_with("//") {
                    continue;
                }
                let code = strip_comments_and_strings(line);
                let mut depth = 0usize;
                let mut saw_brace = false;
                let mut ended_stmt = false;
                for ch in code.chars() {
                    match ch {
                        '{' => {
                            depth += 1;
                            saw_brace = true;
                        }
                        '}' => depth = depth.saturating_sub(1),
                        ';' if depth == 0 => ended_stmt = true,
                        _ => {}
                    }
                }
                state = if saw_brace && depth > 0 {
                    State::InBlock(depth)
                } else if saw_brace || ended_stmt {
                    State::Normal
                } else {
                    State::PendingItem
                };
            }
            State::InBlock(mut depth) => {
                let code = strip_comments_and_strings(line);
                for ch in code.chars() {
                    match ch {
                        '{' => depth += 1,
                        '}' => depth = depth.saturating_sub(1),
                        _ => {}
                    }
                }
                state = if depth == 0 {
                    State::Normal
                } else {
                    State::InBlock(depth)
                };
            }
        }
    }
    out
}

#[test]
fn source_uses_one_error_mapping_and_shared_helpers_outside_excluded_connector_crates() {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let mut files = Vec::new();
    walk_rs_files(&manifest_dir.join("src"), &mut files);
    walk_rs_files(&manifest_dir.join("crates"), &mut files);

    let mut violations = Vec::new();
    let mut valid_id_defs = Vec::new();

    for path in files {
        let rel = path
            .strip_prefix(manifest_dir)
            .unwrap()
            .to_string_lossy()
            .replace('\\', "/");
        let excluded = EXCLUDED_CONNECTOR_CRATES
            .iter()
            .any(|crate_name| rel.starts_with(&format!("crates/{crate_name}/")));
        if excluded {
            continue;
        }
        let content = fs::read_to_string(&path).unwrap();

        for (line_no, line) in non_test_lines(&content) {
            let trimmed = line.trim();
            if trimmed.starts_with("//") {
                continue;
            }
            if trimmed.contains("api_error(") && rel != "crates/core/src/errors.rs" {
                violations.push(format!("{rel}:{line_no}: raw api_error() call"));
            }
            if trimmed.starts_with("impl IntoResponse for ") && rel != "crates/core/src/errors.rs" {
                violations.push(format!(
                    "{rel}:{line_no}: separate IntoResponse error mapping ({trimmed})"
                ));
            }
            let is_io_helper = trimmed.contains("-> io::Error");
            if !is_io_helper
                && rel != "crates/core/src/errors.rs"
                && rel != "crates/core/src/validation.rs"
                && !rel.starts_with("src/route_guard_app/presets")
            {
                for pat in [
                    "fn invalid(",
                    "fn not_found(",
                    "fn conflict(",
                    "fn positive_id(",
                ] {
                    if trimmed.contains(pat) {
                        violations.push(format!(
                            "{rel}:{line_no}: duplicate helper `{pat}` ({trimmed})"
                        ));
                    }
                }
            }
            if trimmed.contains("fn valid_id(") {
                valid_id_defs.push(format!("{rel}:{line_no}"));
            }
        }
    }

    assert_eq!(
        valid_id_defs,
        vec!["crates/core/src/validation.rs:10".to_owned()],
        "valid_id must have one definition used by both CLI and routes"
    );

    let lib_src = fs::read_to_string(manifest_dir.join("src/lib.rs")).unwrap();
    let lib_prod = non_test_lines(&lib_src);
    assert!(
        lib_prod
            .iter()
            .any(|(_, line)| line.contains("pub(crate) fn api_routes(")),
        "non_test_lines must scan apps/api/src/lib.rs production code"
    );
    let mut body_limit_calls = 0usize;
    for (line_no, line) in lib_prod {
        if let Some(rest) = line.split("DefaultBodyLimit::max(").nth(1) {
            body_limit_calls += 1;
            let arg = rest.trim();
            if arg.starts_with(|c: char| c.is_ascii_digit()) {
                violations.push(format!(
                    "src/lib.rs:{line_no}: literal DefaultBodyLimit::max({arg}"
                ));
            }
        }
    }
    assert!(
        body_limit_calls >= 100,
        "expected non_test_lines to reach route DefaultBodyLimit::max calls in lib.rs (saw {body_limit_calls})"
    );

    assert!(
        violations.is_empty(),
        "IAN-138 step 1 source invariants violated:\n{}",
        violations.join("\n")
    );
}

#[test]
fn openapi_contract_lists_error_code_enum_and_shared_limits() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let schemas = contract["components"]["schemas"].as_object().unwrap();

    let documented_codes: Vec<&str> = schemas["ErrorCode"]["enum"]
        .as_array()
        .expect("ErrorCode enum schema must exist")
        .iter()
        .map(|value| value.as_str().unwrap())
        .collect();
    let expected_codes: Vec<&str> = ErrorCode::ALL.iter().map(|code| code.as_str()).collect();
    assert_eq!(documented_codes, expected_codes);

    for schema_name in [
        "ApiError",
        "ReviewErrorBody",
        "AccessEndedRefusal",
        "VersionKept",
        "CreateConflict",
        "IndependenceConflictError",
        "ManagementReviewIncompleteError",
        "PlaceholdersNotFilled",
        "InvalidControlList",
        "InvalidPack",
    ] {
        assert_eq!(
            schemas[schema_name]["properties"]["error"]["$ref"].as_str(),
            Some("#/components/schemas/ErrorCode"),
            "{schema_name}.error must reference ErrorCode"
        );
    }

    let expected_limits = serde_json::to_value(limits::ApiLimits::current()).unwrap();
    assert_eq!(
        contract[limits::API_LIMITS_EXTENSION],
        expected_limits,
        "top-level x-api-limits extension must match limits::ApiLimits::current()"
    );
    let limit_props = schemas["ApiLimits"]["properties"]
        .as_object()
        .expect("ApiLimits schema must exist");
    let expected_keys: BTreeSet<&str> = expected_limits
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    let actual_keys: BTreeSet<&str> = limit_props.keys().map(String::as_str).collect();
    assert_eq!(actual_keys, expected_keys);
    for (key, value) in expected_limits.as_object().unwrap() {
        assert_eq!(limit_props[key]["default"], *value, "ApiLimits.{key}");
        assert_eq!(limit_props[key]["maximum"], *value, "ApiLimits.{key}");
        assert_eq!(limit_props[key]["minimum"], *value, "ApiLimits.{key}");
    }
}

async fn db_pool() -> PgPool {
    let url = std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL")
        .expect("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL must be set");
    let pool = PgPoolOptions::new()
        .max_connections(5)
        .connect(&url)
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

async fn send_json(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, json)
}

async fn send_raw(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: &str,
    bytes: Vec<u8>,
) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::builder()
                .method(method)
                .uri(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, content_type)
                .body(Body::from(bytes))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    let json = serde_json::from_slice(&body).unwrap_or(Value::Null);
    (status, json)
}

async fn sign_in_as(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    member: &str,
    role: Role,
    presets: &[Preset],
) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    if !presets.is_empty() {
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(workspace)
        .bind(member)
        .bind(presets)
        .execute(pool)
        .await
        .unwrap();
    }
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({ "code": code }).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

struct ConstraintCase<'a> {
    module: &'a str,
    table: &'a str,
    method: Method,
    path: &'a str,
    body: Value,
}

async fn assert_check_constraint_returns_400(
    pool: &PgPool,
    workspace: &str,
    app: &Router,
    cookie: &str,
    case: ConstraintCase<'_>,
) {
    let tag = &workspace[..12];
    let constraint = format!("fixture_reject_{}_{tag}", case.module);
    sqlx::query(&format!(
        "ALTER TABLE {} ADD CONSTRAINT {constraint}
         CHECK (workspace_id <> '{workspace}') NOT VALID",
        case.table
    ))
    .execute(pool)
    .await
    .unwrap();
    let (status, answer) = if case.body.is_null() {
        let response = app
            .clone()
            .oneshot(
                Request::builder()
                    .method(case.method)
                    .uri(case.path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, cookie)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
        let json = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
        (status, json)
    } else {
        send_json(app, case.method, case.path, cookie, case.body).await
    };
    sqlx::query(&format!(
        "ALTER TABLE {} DROP CONSTRAINT IF EXISTS {constraint}",
        case.table
    ))
    .execute(pool)
    .await
    .unwrap();
    assert_eq!(
        (status, answer["error"].as_str()),
        (StatusCode::BAD_REQUEST, Some("invalid_request")),
        "module {} ({}) returned {status} {answer}",
        case.module,
        case.table
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn input_constraint_violations_return_4xx_across_modules() {
    let pool = db_pool().await;
    let store_dir = tempfile::tempdir().unwrap();
    let store = EvidenceStore::create(store_dir.path().join("evidence")).unwrap();
    let dist = tempfile::tempdir().unwrap();
    fs::write(dist.path().join("index.html"), "workspace").unwrap();
    let workspace = access::random_token().unwrap();
    let secret_path = store_dir.path().join("fixture-secret");
    fs::write(
        &secret_path,
        b"synthetic-webhook-secret-of-32-bytes-or-more",
    )
    .unwrap();
    let secret_str = secret_path.to_str().unwrap().to_owned();
    let notifier_env = |key: &str| match key {
        "OPEN_COMPLIANCE_WEBHOOK_URL" => {
            Some("https://hooks.northwind.example/compliance".to_owned())
        }
        "OPEN_COMPLIANCE_WEBHOOK_SECRET_FILE" => Some(secret_str.clone()),
        _ => None,
    };
    let notifier_config = crate::notifications::config::configure_with(&notifier_env, ORIGIN, None)
        .unwrap()
        .unwrap();
    let synthetic_origin = Url::parse("https://127.0.0.1").unwrap();
    let access = AccessPolicy::new(ORIGIN, false, false).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access,
            oidc: None,
            github: None,
        },
        dist.path(),
    )
    .layer(Extension(crate::email_domain::system_resolver()))
    .layer(Extension(Arc::new(
        crate::handoff_package::signing::SigningSecret::derive(&[9; 32]),
    )))
    .layer(Extension(notifier_config))
    .layer(Extension(crate::google_routes::Config::fixture(
        workspace.clone(),
        &secret_str,
    )))
    .layer(Extension(crate::okta_connector::Config::fixture(
        &workspace,
        synthetic_origin.clone(),
        secret_path.clone(),
    )))
    .layer(Extension(crate::rippling::Config::fixture(
        &workspace,
        synthetic_origin,
        secret_path,
    )));

    let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &PRESETS).await;
    let reviewer = sign_in_as(&pool, &app, &workspace, "auditor", Role::Reviewer, &[]).await;
    let _tester = sign_in_as(&pool, &app, &workspace, "tester", Role::Tester, &[]).await;

    // Seed checks so check_review, remediation_tasks, and audit_engagement can target them.
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES
             ($1, 'constraint-check', 'Constraint check', 'Fixture', 'example/repo',
              '2026-03-01T00:00:00Z', 'failed', 'Constraint rule'),
             ($1, 'remediation-check', 'Remediation check', 'Fixture', 'example/repo',
              statement_timestamp(), 'failed', 'Constraint rule')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, 'obs-1', 'constraint-check', 'Finding', 'Fixture observation',
                 '2026-03-01T00:00:00Z', 'Synthetic')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id)
         VALUES ($1, 'auditor', 'constraint-check')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, 'remediation-check', 'github', 'rule', '1', 'remediation-check',
                 'remediation-check', 'complete', '{}', '{}')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let (status, review_view) = app
        .clone()
        .oneshot(
            Request::get("/api/checks/constraint-check/review")
                .header(header::COOKIE, &operator)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap()
        .into_parts();
    assert_eq!(status.status, StatusCode::OK);
    let review_bytes = to_bytes(review_view, 128 * 1024).await.unwrap();
    let review_json: Value = serde_json::from_slice(&review_bytes).unwrap();
    let check_digest = review_json["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. identity / members
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "members",
            table: "workspace_member_profiles",
            method: Method::POST,
            path: "/api/members",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "newMemberId": "new-member",
                "displayName": "New Member",
                "role": "operator",
                "requestId": "req-members"
            }),
        },
    )
    .await;

    // 2. identity / api_tokens
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "api_tokens",
            table: "api_tokens",
            method: Method::POST,
            path: "/api/api-tokens",
            body: json!({
                "requestId": "req-tokens",
                "name": "CI token",
                "scopes": ["read_status"],
                "expiresOn": "2027-01-01"
            }),
        },
    )
    .await;

    // 3. controls / control_register
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "control_register",
            table: "program_controls",
            method: Method::POST,
            path: "/api/controls",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-control",
                "title": "Access review",
                "objective": "Verify access",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": "2027-01-01"
            }),
        },
    )
    .await;

    // 4. controls / check_review
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &reviewer,
        ConstraintCase {
            module: "check_review",
            table: "review_dispositions",
            method: Method::POST,
            path: "/api/checks/constraint-check/review/disposition",
            body: json!({
                "workspaceId": workspace,
                "memberId": "auditor",
                "requestId": "req-review",
                "evidenceRevisionDigest": check_digest,
                "disposition": "accepted",
                "rationale": "Checked"
            }),
        },
    )
    .await;

    // 5. controls / evidence_documents
    {
        let doc_bytes = b"%PDF-1.7\n% constraint fixture\n".to_vec();
        let digest = evidence_store::sha256(&doc_bytes);
        let tag = &workspace[..12];
        let constraint = format!("fixture_reject_evidence_documents_{tag}");
        sqlx::query(&format!(
            "ALTER TABLE evidence_documents ADD CONSTRAINT {constraint}
             CHECK (workspace_id <> '{workspace}') NOT VALID"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let path = format!(
            "/api/documents?workspaceId={workspace}&memberId=priya&requestId=req-doc\
             &title=Policy&classification=internal&ownerMemberId=priya\
             &fileName=policy.pdf&sha256=sha256:{digest}"
        );
        let (status, answer) = send_raw(
            &app,
            Method::POST,
            &path,
            &operator,
            "application/pdf",
            doc_bytes,
        )
        .await;
        sqlx::query(&format!(
            "ALTER TABLE evidence_documents DROP CONSTRAINT IF EXISTS {constraint}"
        ))
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            (status, answer["error"].as_str()),
            (StatusCode::BAD_REQUEST, Some("invalid_request")),
            "module evidence_documents returned {status} {answer}"
        );
    }

    // 6. controls / external_findings
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "external_findings",
            table: "external_findings",
            method: Method::POST,
            path: "/api/external-findings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-finding",
                "title": "Pentest finding",
                "scope": "API",
                "testerMemberId": "tester",
                "remediationOwnerMemberId": "priya"
            }),
        },
    )
    .await;

    // 7. controls / framework_packs
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "framework_packs",
            table: "framework_pack_activations",
            method: Method::POST,
            path: "/api/framework-packs/shipped/aicpa-soc2-security/2017/activation",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-pack",
                "active": true
            }),
        },
    )
    .await;

    // 8. controls / custom_rules
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "custom_rules",
            table: "custom_rules",
            method: Method::POST,
            path: "/api/custom-rules",
            body: json!({
                "requestId": "req-custom-rule",
                "id": "custom-backup-check",
                "title": "Backup verification",
                "description": "Nightly restore verification",
                "passesWhen": "Restore succeeds",
                "failsWhen": "Restore fails",
                "cadenceHours": 24
            }),
        },
    )
    .await;

    // 9. controls / change_records
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "change_records",
            table: "change_records",
            method: Method::POST,
            path: "/api/changes",
            body: json!({
                "requestId": "req-change",
                "title": "Rotate IAM policy",
                "category": "cloud-console-and-iam",
                "changeType": "normal",
                "description": "Tighten read policy"
            }),
        },
    )
    .await;

    // 10. controls / vulnerabilities
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "vulnerabilities",
            table: "vulnerabilities",
            method: Method::POST,
            path: "/api/vulnerabilities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vuln",
                "source": "manual",
                "title": "Outdated TLS cipher",
                "description": "Disable CBC",
                "severity": "high",
                "foundAt": "2026-03-01",
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 11. remediation / remediation_tasks
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "remediation_tasks",
            table: "remediation_tasks",
            method: Method::POST,
            path: "/api/remediations",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-remediation",
                "sourceKind": "connector_check",
                "sourceId": "remediation-check",
                "ownerMemberId": "priya",
                "severity": "high"
            }),
        },
    )
    .await;

    // 12. audit / audit_engagement
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "audit_engagement",
            table: "audit_engagements",
            method: Method::POST,
            path: "/api/audit-engagements",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-engagement",
                "title": "Annual audit",
                "reviewerMemberId": "auditor",
                "periodFrom": "2026-01-01",
                "periodUntil": "2026-04-01",
                "accessStartsOn": "2027-01-01",
                "accessEndsOn": "2027-02-01",
                "selections": [{
                    "kind": "check",
                    "checkId": "constraint-check",
                    "evidenceRevisionDigest": check_digest
                }]
            }),
        },
    )
    .await;

    // 13. audit / vendors
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "vendors",
            table: "vendors",
            method: Method::POST,
            path: "/api/vendors",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-vendor",
                "name": "Acme Cloud",
                "service": "Managed storage",
                "ownerMemberId": "priya",
                "dataShared": "internal",
                "processingRole": "processor",
                "country": "United States"
            }),
        },
    )
    .await;

    // 14. audit / governance
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "governance",
            table: "internal_audits",
            method: Method::POST,
            path: "/api/internal-audits",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-audit",
                "title": "Q1 internal audit",
                "scope": "Core controls",
                "criteria": "ISO 27001",
                "plannedDate": "2027-06-01",
                "auditorName": "External Assessor",
                "independenceNote": "Independent third party"
            }),
        },
    )
    .await;

    // 15. audit / incidents
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "incidents",
            table: "incidents",
            method: Method::POST,
            path: "/api/incidents",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-incident",
                "title": "Suspicious login",
                "description": "Blocked token replay",
                "kind": "security",
                "severity": "medium",
                "detectedAt": "2026-03-01T10:00:00Z",
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 16. audit / data_subject_requests
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "data_subject_requests",
            table: "data_subject_requests",
            method: Method::POST,
            path: "/api/data-subject-requests",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-dsr",
                "receivedOn": "2026-03-01",
                "intakeChannel": "email",
                "processingRole": "controller",
                "requesterType": "customer_user",
                "requestTypes": ["access"],
                "summary": "Copy of personal data",
                "ownerMemberId": "priya"
            }),
        },
    )
    .await;

    // 17. audit / processing_activities
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "processing_activities",
            table: "processing_activities",
            method: Method::POST,
            path: "/api/processing-activities",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-ropa",
                "name": "Customer billing",
                "purpose": "Invoice processing",
                "role": "controller",
                "legalBasis": "contract",
                "ownerMemberId": "priya",
                "reviewIntervalDays": 365
            }),
        },
    )
    .await;

    // 18. audit / trust_center
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "trust_center",
            table: "trust_center_settings",
            method: Method::PUT,
            path: "/api/trust-center/settings",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "subprocessorsEnabled": true,
                "title": "Trust Center"
            }),
        },
    )
    .await;

    // 19. email_domain
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "email_domain",
            table: "email_domains",
            method: Method::POST,
            path: "/api/email-domains",
            body: json!({
                "name": "example.org",
                "sendsMail": true,
                "selectors": ["default"]
            }),
        },
    )
    .await;

    // 20. views / test_settings
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "test_settings",
            table: "test_settings",
            method: Method::PUT,
            path: "/api/test-catalog/google-workspace.all-users-2sv/settings/excluded_accounts",
            body: json!({
                "state": "operator",
                "value": { "kind": "names", "names": ["service-account-1"] }
            }),
        },
    )
    .await;

    // 21. controls / check_drafts
    let draft_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_drafts
             (workspace_id, check_id, requested_by_member_id, request_id, request_digest,
              evidence_revision_digest, model, prompt_version, sources, citations)
         VALUES ($1, 'constraint-check', 'priya', 'req-seed-draft', $2, $3,
                 'fixture-model', 'follow-up-request-v1', '[]'::jsonb, '[]'::jsonb)
         RETURNING id",
    )
    .bind(&workspace)
    .bind(&[7u8; 32][..])
    .bind(&check_digest)
    .fetch_one(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_draft_events
             (workspace_id, check_id, draft_id, version, action, text,
              actor_member_id, request_id, request_digest)
         VALUES ($1, 'constraint-check', $2, 1, 'generated', 'Follow up on missing evidence',
                 'priya', 'req-seed-draft', $3)",
    )
    .bind(&workspace)
    .bind(draft_id)
    .bind(&[7u8; 32][..])
    .execute(&pool)
    .await
    .unwrap();
    let draft_decision_path = format!("/api/checks/constraint-check/drafts/{draft_id}/decisions");
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "check_drafts",
            table: "check_draft_events",
            method: Method::POST,
            path: &draft_decision_path,
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-draft-dismiss",
                "version": 1,
                "decision": "dismiss"
            }),
        },
    )
    .await;

    // 22. audit / handoff_package
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "handoff_package",
            table: "handoff_signing_keys",
            method: Method::POST,
            path: "/api/handoff-signing-keys/rotate",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": "req-handoff-rotate"
            }),
        },
    )
    .await;

    // 23. audit / platform_migration
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "platform_migration",
            table: "migration_upload_sessions",
            method: Method::POST,
            path: "/api/migrations/uploads",
            body: json!({
                "sourcePlatform": "drata",
                "fileName": "export.zip"
            }),
        },
    )
    .await;

    // 24. views / notifications
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "notifications",
            table: "notification_deliveries",
            method: Method::POST,
            path: "/api/notifications/test",
            body: Value::Null,
        },
    )
    .await;

    // 25. views / connector_inventory_routes
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "connector_inventory",
            table: "connector_inventory",
            method: Method::POST,
            path: "/api/connectors/inventory/rippling/disconnect",
            body: Value::Null,
        },
    )
    .await;

    // 26. github / github_schedule
    sqlx::query(
        "INSERT INTO github_check_schedules
             (workspace_id, installation_id, repository_id, start_at, interval_hours, enabled, next_due_at)
         VALUES ($1, 1, 1, statement_timestamp(), 24, true,
                 statement_timestamp() + interval '24 hours')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "github",
            table: "github_check_schedules",
            method: Method::POST,
            path: "/api/connectors/github/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 27. google / google_routes
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "google",
            table: "google_workspace_schedules",
            method: Method::PUT,
            path: "/api/connectors/google-workspace/schedule",
            body: json!({
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 28. okta / okta_connector
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "okta",
            table: "okta_check_schedules",
            method: Method::POST,
            path: "/api/connectors/okta/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 29. hr / rippling
    assert_check_constraint_returns_400(
        &pool,
        &workspace,
        &app,
        &operator,
        ConstraintCase {
            module: "hr",
            table: "rippling_check_schedules",
            method: Method::POST,
            path: "/api/connectors/rippling/schedule",
            body: json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "intervalHours": 24,
                "enabled": false
            }),
        },
    )
    .await;

    // 30. Unique constraint violation (SQLSTATE 23505) returns 409 Conflict instead of 500.
    {
        let tag = &workspace[..12];
        let index = format!("fixture_unique_controls_{tag}");
        let create_control = |req_id: &str| {
            json!({
                "workspaceId": workspace,
                "memberId": "priya",
                "requestId": req_id,
                "title": "Unique title check",
                "objective": "Verify unique mapping",
                "scope": "Production",
                "ownerMemberId": "priya",
                "applicability": "applicable",
                "nextReviewOn": "2027-01-01"
            })
        };
        let (first_status, first_body) = send_json(
            &app,
            Method::POST,
            "/api/controls",
            &operator,
            create_control("req-uniq-1"),
        )
        .await;
        assert_eq!(first_status, StatusCode::CREATED, "{first_body}");
        sqlx::query(&format!(
            "CREATE UNIQUE INDEX {index} ON program_controls (workspace_id)
             WHERE workspace_id = '{workspace}'"
        ))
        .execute(&pool)
        .await
        .unwrap();
        let (dup_status, dup_body) = send_json(
            &app,
            Method::POST,
            "/api/controls",
            &operator,
            create_control("req-uniq-2"),
        )
        .await;
        sqlx::query(&format!("DROP INDEX IF EXISTS {index}"))
            .execute(&pool)
            .await
            .unwrap();
        assert_eq!(
            (dup_status, dup_body["error"].as_str()),
            (StatusCode::CONFLICT, Some("conflict")),
            "unique violation returned {dup_status} {dup_body}"
        );
    }
}
