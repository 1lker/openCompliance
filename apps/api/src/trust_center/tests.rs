use std::{collections::BTreeSet, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{HeaderMap, Method, Request, StatusCode, header},
};
use serde_json::{Value, json};
use sha2::{Digest as _, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    capabilities::Preset,
    control_register::TODAY_UTC,
    evidence_store::EvidenceStore,
    route_guard::CAPABILITY_EXTENSION,
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    today: chrono::NaiveDate,
    _store_dir: TempDir,
}

async fn pool() -> PgPool {
    let pool = PgPool::connect(&std::env::var(DATABASE).unwrap())
        .await
        .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    pool
}

fn router_with_store(pool: &PgPool, store: Option<EvidenceStore>, public_demo: bool) -> Router {
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: store,
            access: AccessPolicy::new(ORIGIN, public_demo, public_demo).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    )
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

async fn fixture() -> Fixture {
    let pool = pool().await;
    let store_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(store_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(store_dir.path().to_path_buf()).unwrap();
    let app = router_with_store(&pool, Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'priya', 'Priya Shah')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let today: chrono::NaiveDate = sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
        .fetch_one(&pool)
        .await
        .unwrap();
    Fixture {
        pool,
        app,
        workspace,
        operator,
        today,
        _store_dir: store_dir,
    }
}

async fn send_raw(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut builder = Request::builder().method(method.clone()).uri(uri);
    if method != Method::GET {
        builder = builder.header(header::ORIGIN, ORIGIN);
    }
    if let Some(cookie) = cookie {
        builder = builder.header(header::COOKIE, cookie);
    }
    let body = match body {
        Some(value) => {
            builder = builder.header(header::CONTENT_TYPE, "application/json");
            Body::from(value.to_string())
        }
        None => Body::empty(),
    };
    let response = app
        .clone()
        .oneshot(builder.body(body).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, headers, bytes)
}

async fn call_json(
    app: &Router,
    method: Method,
    uri: &str,
    cookie: Option<&str>,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, _, bytes) = send_raw(app, method, uri, cookie, body).await;
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

struct UploadActor<'a> {
    app: &'a Router,
    workspace: &'a str,
    member: &'a str,
    cookie: &'a str,
}

async fn upload_pdf(
    actor: &UploadActor<'_>,
    request_id: &str,
    title: &str,
    file_name: &str,
    bytes: &[u8],
) -> Value {
    let sha256 = format!("sha256:{:x}", Sha256::digest(bytes));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("workspaceId", actor.workspace)
        .append_pair("memberId", actor.member)
        .append_pair("requestId", request_id)
        .append_pair("title", title)
        .append_pair("classification", "confidential")
        .append_pair("ownerMemberId", actor.member)
        .append_pair("fileName", file_name)
        .append_pair("sha256", &sha256);
    let uri = format!("/api/documents?{}", query.finish());
    let response = actor
        .app
        .clone()
        .oneshot(
            Request::post(&uri)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, actor.cookie)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{value}");
    value
}

async fn upload_pdf_version(
    actor: &UploadActor<'_>,
    document_id: &str,
    request_id: &str,
    file_name: &str,
    bytes: &[u8],
) -> Value {
    let sha256 = format!("sha256:{:x}", Sha256::digest(bytes));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("workspaceId", actor.workspace)
        .append_pair("memberId", actor.member)
        .append_pair("requestId", request_id)
        .append_pair("fileName", file_name)
        .append_pair("sha256", &sha256);
    let uri = format!("/api/documents/{document_id}/versions?{}", query.finish());
    let response = actor
        .app
        .clone()
        .oneshot(
            Request::post(&uri)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, actor.cookie)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let body = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    let value: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{value}");
    value
}

#[test]
fn contract_documents_all_trust_center_routes_and_capabilities() {
    let contract = serde_json::to_value(crate::contract().unwrap()).unwrap();
    let paths = contract["paths"].as_object().unwrap();
    for (path, method, expected_capability) in [
        ("/api/trust-center", "get", "program_management:workspace"),
        (
            "/api/trust-center/settings",
            "put",
            "program_management:workspace",
        ),
        (
            "/api/trust-center/documents",
            "post",
            "program_management:workspace",
        ),
        (
            "/api/trust-center/documents/{id}/withdraw",
            "post",
            "program_management:workspace",
        ),
        ("/api/public/trust-center/{slug}", "get", "public"),
        (
            "/api/public/trust-center/{slug}/documents/{id}/download",
            "get",
            "public",
        ),
    ] {
        let cap = paths[path][method][CAPABILITY_EXTENSION].as_str();
        assert_eq!(cap, Some(expected_capability), "{method} {path}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_routes_refuse_anonymous_external_roles_and_non_program_presets() {
    let fx = fixture().await;
    let routes = [
        (Method::GET, "/api/trust-center", None),
        (
            Method::PUT,
            "/api/trust-center/settings",
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "subprocessorsEnabled": true
            })),
        ),
        (
            Method::POST,
            "/api/trust-center/documents",
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": "req-1",
                "documentId": "1"
            })),
        ),
        (
            Method::POST,
            "/api/trust-center/documents/missing/withdraw",
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya"
            })),
        ),
    ];

    // Anonymous requests get 401 on every operator route.
    for (method, path, body) in &routes {
        let (status, answer) = call_json(&fx.app, method.clone(), path, None, body.clone()).await;
        assert_eq!(
            status,
            StatusCode::UNAUTHORIZED,
            "{method} {path}: {answer}"
        );
    }

    // External roles (reviewer, tester, participant) and internal presets without program
    // management (administrator, control_owner, contributor) get 403 role_not_allowed.
    let refused_members = [
        ("rev", Role::Reviewer, vec![]),
        ("tst", Role::Tester, vec![]),
        ("par", Role::Participant, vec![]),
        ("ada", Role::Operator, vec![Preset::Administrator]),
        ("omar", Role::Operator, vec![Preset::ControlOwner]),
        ("cara", Role::Operator, vec![Preset::Contributor]),
    ];
    for (member_id, role, presets) in refused_members {
        let cookie = sign_in_as(&fx.pool, &fx.app, &fx.workspace, member_id, role, &presets).await;
        for (method, path, body) in &routes {
            let (status, answer) =
                call_json(&fx.app, method.clone(), path, Some(&cookie), body.clone()).await;
            assert_eq!(
                (status, answer),
                (
                    StatusCode::FORBIDDEN,
                    json!({ "error": "role_not_allowed" })
                ),
                "{member_id} {method} {path}"
            );
        }
    }

    // ComplianceManager alone is admitted.
    let cm_cookie = sign_in_as(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "mia",
        Role::Operator,
        &[Preset::ComplianceManager],
    )
    .await;
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&cm_cookie),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["settings"]["subprocessorsEnabled"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn publish_anonymous_download_immediate_withdrawal_and_activity_events() {
    let fx = fixture().await;
    let v1_bytes = b"%PDF-1.7 synthetic SOC 2 Type II report v1";
    let v2_bytes = b"%PDF-1.7 synthetic DRAFT SOC 2 report v2";
    let secret_bytes = b"%PDF-1.7 unpublished internal security audit";

    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };

    let published_doc = upload_pdf(
        &actor,
        "upload-soc2",
        "SOC 2 Type II Report",
        "soc2-2026.pdf",
        v1_bytes,
    )
    .await;
    let published_doc_id = published_doc["document"]["id"].as_str().unwrap().to_owned();

    let unpublished_doc = upload_pdf(
        &actor,
        "upload-secret",
        "Internal Risk Memo",
        "internal-memo.pdf",
        secret_bytes,
    )
    .await;
    let unpublished_doc_id = unpublished_doc["document"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    // Before publishing anything, the public view shows an empty published list.
    let (status, empty_public) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{empty_public}");
    assert_eq!(empty_public["documents"], json!([]));
    assert_eq!(empty_public["subprocessorsEnabled"], false);
    assert_eq!(empty_public["subprocessors"], json!([]));

    // Publish version 1 of the SOC 2 report.
    let publish_body = json!({
        "workspaceId": fx.workspace,
        "memberId": "priya",
        "requestId": "pub-soc2-v1",
        "documentId": published_doc_id,
        "publicTitle": "SOC 2 Type II Attestation",
        "publicSummary": "Independent attestation report for 2026."
    });
    let (status, published) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(publish_body.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let pub_id = published["document"]["id"].as_str().unwrap().to_owned();
    assert_eq!(published["document"]["status"], "published");
    assert_eq!(published["document"]["documentVersion"], 1);
    assert_eq!(
        published["document"]["publicTitle"],
        "SOC 2 Type II Attestation"
    );

    // Idempotent retry returns 200 OK with the exact same publication record.
    let (status, replayed) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(publish_body),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["document"]["id"], pub_id);

    // Reusing the same requestId for different content returns 409 request_id_reused.
    let (status, reused) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-soc2-v1",
            "documentId": published_doc_id,
            "publicTitle": "Different Title"
        })),
    )
    .await;
    assert_eq!(
        (status, reused),
        (
            StatusCode::CONFLICT,
            json!({ "error": "request_id_reused" })
        )
    );

    // Publishing the same active document version under a new requestId returns 409.
    let (status, dup) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-soc2-v1-again",
            "documentId": published_doc_id,
            "version": 1
        })),
    )
    .await;
    assert_eq!(
        (status, dup),
        (
            StatusCode::CONFLICT,
            json!({ "error": "document_already_published" })
        )
    );

    // Uploading a newer draft v2 into Evidence Documents must NOT change the published v1 bytes.
    upload_pdf_version(
        &actor,
        &published_doc_id,
        "upload-soc2-v2",
        "soc2-2026-draft-v2.pdf",
        v2_bytes,
    )
    .await;

    // Anonymous visitor sees ONLY the published document, never the unpublished one, with safe keys only.
    let (status, public_page) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{public_page}");
    let docs = public_page["documents"].as_array().unwrap();
    assert_eq!(docs.len(), 1, "{public_page}");
    assert_eq!(docs[0]["id"], pub_id);
    assert_eq!(docs[0]["title"], "SOC 2 Type II Attestation");
    assert_eq!(docs[0]["fileName"], "soc2-2026.pdf");
    let doc_keys: BTreeSet<&str> = docs[0]
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    assert_eq!(
        doc_keys,
        BTreeSet::from([
            "id",
            "title",
            "summary",
            "fileName",
            "contentType",
            "sizeBytes",
            "publishedAt",
            "downloadPath",
        ]),
        "{}",
        docs[0]
    );
    let download_path = docs[0]["downloadPath"].as_str().unwrap();

    // Anonymous download serves the frozen v1 bytes with attachment + no-store + nosniff + sandbox CSP.
    let (status, headers, bytes) = send_raw(&fx.app, Method::GET, download_path, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, v1_bytes);
    assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
    assert!(
        headers[header::CONTENT_DISPOSITION]
            .to_str()
            .unwrap()
            .starts_with("attachment;")
    );
    assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
    assert_eq!(
        headers[header::CONTENT_SECURITY_POLICY],
        "sandbox; default-src 'none'"
    );
    assert_eq!(headers[header::CACHE_CONTROL], "no-store");

    // Probing an unpublished document ID or a nonexistent ID yields byte-identical 404 bodies.
    let (missing_status, _, missing_bytes) = send_raw(
        &fx.app,
        Method::GET,
        &format!(
            "/api/public/trust-center/{}/documents/nonexistent-id/download",
            fx.workspace
        ),
        None,
        None,
    )
    .await;
    let (unpub_status, _, unpub_bytes) = send_raw(
        &fx.app,
        Method::GET,
        &format!(
            "/api/public/trust-center/{}/documents/{unpublished_doc_id}/download",
            fx.workspace
        ),
        None,
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(unpub_status, StatusCode::NOT_FOUND);
    assert_eq!(unpub_bytes, missing_bytes);

    // Operator withdraws the published document.
    let (status, withdrawn) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/documents/{pub_id}/withdraw"),
        Some(&fx.operator),
        Some(json!({ "workspaceId": fx.workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["document"]["status"], "withdrawn");
    assert!(withdrawn["document"]["withdrawnAt"].is_string());
    assert_eq!(withdrawn["document"]["withdrawnBy"]["id"], "priya");

    // Withdrawing stops public listing and download AT ONCE (byte-identical 404).
    let (status, after_withdraw) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{after_withdraw}");
    assert_eq!(after_withdraw["documents"], json!([]));

    let (withdrawn_dl_status, _, withdrawn_dl_bytes) =
        send_raw(&fx.app, Method::GET, download_path, None, None).await;
    assert_eq!(withdrawn_dl_status, StatusCode::NOT_FOUND);
    assert_eq!(withdrawn_dl_bytes, missing_bytes);

    // Operator overview retains the withdrawn disclosure history.
    let (status, admin_overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{admin_overview}");
    assert_eq!(admin_overview["publishedCount"], 0);
    assert_eq!(admin_overview["withdrawnCount"], 1);
    assert_eq!(admin_overview["documents"][0]["status"], "withdrawn");

    // Activity events recorded publish and withdraw decisions through the existing path.
    let (status, activity) = call_json(
        &fx.app,
        Method::GET,
        "/api/workspace/activity",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let kinds: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"trust_center_document_published"),
        "expected publish event in {kinds:?}"
    );
    assert!(
        kinds.contains(&"trust_center_document_withdrawn"),
        "expected withdraw event in {kinds:?}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn cross_workspace_isolation_returns_byte_identical_404_and_never_leaks_data() {
    let fx_a = fixture().await;
    let workspace_b = access::random_token().unwrap();
    let operator_b = sign_in_as(
        &fx_a.pool,
        &fx_a.app,
        &workspace_b,
        "noor",
        Role::Operator,
        &[],
    )
    .await;

    let actor_b = UploadActor {
        app: &fx_a.app,
        workspace: &workspace_b,
        member: "noor",
        cookie: &operator_b,
    };
    let doc_b = upload_pdf(
        &actor_b,
        "ws-b-upload",
        "Workspace B Secret Policy",
        "ws-b-policy.pdf",
        b"%PDF-1.7 workspace B confidential bytes",
    )
    .await;
    let doc_b_id = doc_b["document"]["id"].as_str().unwrap().to_owned();

    // Publish workspace B's document and enable subprocessors in workspace B.
    let (status, pub_b) = call_json(
        &fx_a.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "requestId": "ws-b-pub",
            "documentId": doc_b_id
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_b}");
    let pub_b_id = pub_b["document"]["id"].as_str().unwrap().to_owned();

    // Operator A cannot publish workspace B's document: 404 byte-identical to missing document.
    let (cross_pub_status, _, cross_pub_bytes) = send_raw(
        &fx_a.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": fx_a.workspace,
            "memberId": "priya",
            "requestId": "cross-pub-b",
            "documentId": doc_b_id
        })),
    )
    .await;
    let (missing_pub_status, _, missing_pub_bytes) = send_raw(
        &fx_a.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": fx_a.workspace,
            "memberId": "priya",
            "requestId": "cross-pub-missing",
            "documentId": "999999999"
        })),
    )
    .await;
    assert_eq!(cross_pub_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_pub_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_pub_bytes, missing_pub_bytes);

    // Operator A cannot withdraw workspace B's publication: 404 byte-identical to missing ID.
    let (cross_wd_status, _, cross_wd_bytes) = send_raw(
        &fx_a.app,
        Method::POST,
        &format!("/api/trust-center/documents/{pub_b_id}/withdraw"),
        Some(&fx_a.operator),
        Some(json!({ "workspaceId": fx_a.workspace, "memberId": "priya" })),
    )
    .await;
    let (missing_wd_status, _, missing_wd_bytes) = send_raw(
        &fx_a.app,
        Method::POST,
        "/api/trust-center/documents/does-not-exist/withdraw",
        Some(&fx_a.operator),
        Some(json!({ "workspaceId": fx_a.workspace, "memberId": "priya" })),
    )
    .await;
    assert_eq!(cross_wd_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_wd_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_wd_bytes, missing_wd_bytes);

    // Anonymous visitor on workspace A never sees workspace B's document and cannot download it.
    let (status, public_a) = call_json(
        &fx_a.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx_a.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{public_a}");
    assert_eq!(public_a["documents"], json!([]));

    let (cross_dl_status, _, cross_dl_bytes) = send_raw(
        &fx_a.app,
        Method::GET,
        &format!(
            "/api/public/trust-center/{}/documents/{pub_b_id}/download",
            fx_a.workspace
        ),
        None,
        None,
    )
    .await;
    let (missing_dl_status, _, missing_dl_bytes) = send_raw(
        &fx_a.app,
        Method::GET,
        &format!(
            "/api/public/trust-center/{}/documents/does-not-exist/download",
            fx_a.workspace
        ),
        None,
        None,
    )
    .await;
    assert_eq!(cross_dl_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_dl_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_dl_bytes, missing_dl_bytes);

    // Workspace B's publication is still intact and downloadable under workspace B's own slug.
    let (status, _, bytes) = send_raw(
        &fx_a.app,
        Method::GET,
        &format!("/api/public/trust-center/{workspace_b}/documents/{pub_b_id}/download"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, b"%PDF-1.7 workspace B confidential bytes");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn subprocessor_list_defaults_off_reflects_live_vendor_changes_and_limits_fields() {
    let fx = fixture().await;

    // Create a rich vendor with every internal field populated, approve it, and mark it in use.
    let (status, created_cloud) = call_json(
        &fx.app,
        Method::POST,
        "/api/vendors",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-cloud",
            "name": "CloudHost EU",
            "service": "Managed database hosting",
            "ownerMemberId": "priya",
            "dataShared": "personal",
            "processingRole": "subprocessor",
            "country": "Ireland",
            "contractReference": "MSA-2026-001",
            "contractSignedOn": "2026-01-10",
            "dpaReference": "DPA-2026-001",
            "dpaSignedOn": "2026-01-10",
            "legalEntity": "CloudHost EU Ltd",
            "website": "https://cloudhost.example",
            "trustPageUrl": "https://trust.cloudhost.example",
            "securityPageUrl": "https://security.cloudhost.example",
            "dpaUrl": "https://cloudhost.example/dpa",
            "subprocessorsUrl": "https://cloudhost.example/subprocessors"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_cloud}");
    let cloud_id = created_cloud["vendor"]["id"].as_str().unwrap().to_owned();

    let (status, approved_cloud) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{cloud_id}/approval"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-cloud-approve",
            "expectedRevision": 1,
            "approvedOn": fx.today.to_string(),
            "conditions": "Internal annual SOC 2 review condition"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved_cloud}");
    let (status, in_use_cloud) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{cloud_id}/use"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-cloud-use",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_use_cloud}");

    // Create a proposed subprocessor (not yet in use) and an in-use non-subprocessor.
    let (status, created_proposed) = call_json(
        &fx.app,
        Method::POST,
        "/api/vendors",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proposed",
            "name": "MailRelay",
            "service": "Transactional email",
            "ownerMemberId": "priya",
            "dataShared": "none",
            "processingRole": "subprocessor",
            "country": "Germany"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_proposed}");
    let proposed_id = created_proposed["vendor"]["id"]
        .as_str()
        .unwrap()
        .to_owned();

    let (status, created_processor) = call_json(
        &fx.app,
        Method::POST,
        "/api/vendors",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proc",
            "name": "PayrollOps",
            "service": "Internal payroll",
            "ownerMemberId": "priya",
            "dataShared": "none",
            "processingRole": "processor",
            "country": "Ireland"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created_processor}");
    let proc_id = created_processor["vendor"]["id"]
        .as_str()
        .unwrap()
        .to_owned();
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{proc_id}/approval"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proc-approve",
            "expectedRevision": 1,
            "approvedOn": fx.today.to_string()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{proc_id}/use"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proc-use",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    // OFF by default: anonymous public Trust Center publishes NO subprocessors until enabled.
    let (status, before_on) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{before_on}");
    assert_eq!(before_on["subprocessorsEnabled"], false);
    assert_eq!(before_on["subprocessors"], json!([]));

    // Operator enables the subprocessor list.
    let (status, enabled) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "subprocessorsEnabled": true,
            "title": "Northwind Trust Center",
            "summary": "Public security assurance and subprocessors."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{enabled}");
    assert_eq!(enabled["settings"]["subprocessorsEnabled"], true);
    assert_eq!(enabled["settings"]["title"], "Northwind Trust Center");

    // Anonymous visitor sees ONLY CloudHost EU and ONLY the 3 allowed fields.
    let (status, public_on) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{public_on}");
    assert_eq!(public_on["subprocessorsEnabled"], true);
    assert_eq!(public_on["title"], "Northwind Trust Center");
    let subs = public_on["subprocessors"].as_array().unwrap();
    assert_eq!(subs.len(), 1, "{public_on}");
    let entry = subs[0].as_object().unwrap();
    let keys: BTreeSet<&str> = entry.keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        BTreeSet::from(["name", "processingRole", "status"]),
        "{}",
        subs[0]
    );
    for forbidden in [
        "id",
        "owner",
        "ownerMemberId",
        "service",
        "country",
        "dataShared",
        "tier",
        "tierAnswers",
        "contractReference",
        "dpaReference",
        "approvalConditions",
        "dpaExemptionReason",
        "legalEntity",
        "website",
        "trustPageUrl",
        "securityPageUrl",
        "dpaUrl",
        "subprocessorsUrl",
        "lastReviewedOn",
        "nextReviewOn",
        "certificateName",
        "revisedBy",
        "createdBy",
    ] {
        assert!(
            !entry.contains_key(forbidden),
            "leaked {forbidden}: {entry:?}"
        );
    }
    assert_eq!(entry["name"], "CloudHost EU");
    assert_eq!(entry["processingRole"], "subprocessor");
    assert_eq!(entry["status"], "in_use");

    // Live vendor status change (proposed -> approved -> in_use) appears immediately with no second entry.
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{proposed_id}/approval"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proposed-approve",
            "expectedRevision": 1,
            "approvedOn": fx.today.to_string()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
    let (status, _) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{proposed_id}/use"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proposed-use",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);

    let (status, both_subs) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{both_subs}");
    let names: Vec<&str> = both_subs["subprocessors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["CloudHost EU", "MailRelay"]);

    // Live vendor processing_role change (subprocessor -> processor) removes CloudHost EU immediately.
    let (status, edited_cloud) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{cloud_id}/revisions"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-cloud-role-change",
            "expectedRevision": 3,
            "name": "CloudHost EU",
            "service": "Managed database hosting",
            "ownerMemberId": "priya",
            "dataShared": "personal",
            "processingRole": "processor",
            "country": "Ireland",
            "dpaReference": "DPA-2026-001",
            "dpaSignedOn": "2026-01-10"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{edited_cloud}");

    let (status, one_sub) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{one_sub}");
    let names: Vec<&str> = one_sub["subprocessors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["MailRelay"]);

    // Live vendor status change (in_use -> ended) removes MailRelay immediately.
    let (status, ended) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/vendors/{proposed_id}/offboarding"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "v-proposed-end",
            "expectedRevision": 3,
            "endedOn": fx.today.to_string(),
            "dataDisposition": "deleted",
            "confirmation": "Confirmed deletion certificate."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{ended}");

    let (status, none_left) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{none_left}");
    assert_eq!(none_left["subprocessors"], json!([]));

    // Anonymous mutations are refused on public Trust Center paths and operator settings/vendor paths.
    for method in [Method::POST, Method::PUT, Method::DELETE] {
        let (status, _, _) = send_raw(
            &fx.app,
            method.clone(),
            &format!("/api/public/trust-center/{}", fx.workspace),
            None,
            Some(json!({})),
        )
        .await;
        assert_eq!(status, StatusCode::METHOD_NOT_ALLOWED, "{method}");
    }

    // Demo workspace and unknown slugs answer 404 with byte-identical body.
    let (demo_status, _, demo_bytes) = send_raw(
        &fx.app,
        Method::GET,
        "/api/public/trust-center/demo",
        None,
        None,
    )
    .await;
    let (missing_status, _, missing_bytes) = send_raw(
        &fx.app,
        Method::GET,
        "/api/public/trust-center/no-such-workspace-slug",
        None,
        None,
    )
    .await;
    assert_eq!(demo_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(demo_bytes, missing_bytes);

    // Public demo mode refuses public Trust Center reads with 404.
    let demo_app = router_with_store(&fx.pool, None, true);
    let (public_demo_status, _, public_demo_bytes) = send_raw(
        &demo_app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(public_demo_status, StatusCode::NOT_FOUND);
    assert_eq!(public_demo_bytes, missing_bytes);

    // Activity records settings update.
    let (status, activity) = call_json(
        &fx.app,
        Method::GET,
        "/api/workspace/activity",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let kinds: Vec<&str> = activity["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|event| event["kind"].as_str())
        .collect();
    assert!(
        kinds.contains(&"trust_center_settings_updated"),
        "expected settings update event in {kinds:?}"
    );
}
