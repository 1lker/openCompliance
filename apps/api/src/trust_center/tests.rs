use open_compliance_core::canonical_json::hex_lower;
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

mod site;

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
    crate::test_support::connect_and_migrate_env(DATABASE).await
}

fn router_with_store(pool: &PgPool, store: Option<EvidenceStore>, public_demo: bool) -> Router {
    // A test binary has no stamp command, so a grant download stamps its PDF on a thread.
    crate::trust_center::access_requests::watermark::stamp_on_this_process();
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
    let today: chrono::NaiveDate =
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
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

/// A synthetic one-page PDF, written out by hand; `label` tells two of them apart.
fn one_page_pdf(label: &str) -> Vec<u8> {
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>",
        "<< /Type /Pages /Kids [3 0 R] /Count 1 /MediaBox [0 0 595 842] >>",
        "<< /Type /Page /Parent 2 0 R >>",
    ];
    let mut pdf = format!("%PDF-1.4\n% {label}\n").into_bytes();
    let mut offsets = Vec::new();
    for (index, object) in objects.iter().enumerate() {
        offsets.push(pdf.len());
        pdf.extend(format!("{} 0 obj\n{object}\nendobj\n", index + 1).into_bytes());
    }
    let xref = pdf.len();
    let size = objects.len() + 1;
    pdf.extend(format!("xref\n0 {size}\n0000000000 65535 f \n").into_bytes());
    for offset in offsets {
        pdf.extend(format!("{offset:010} 00000 n \n").into_bytes());
    }
    pdf.extend(
        format!("trailer\n<< /Size {size} /Root 1 0 R >>\nstartxref\n{xref}\n%%EOF\n").into_bytes(),
    );
    pdf
}

async fn upload_pdf(
    actor: &UploadActor<'_>,
    request_id: &str,
    title: &str,
    file_name: &str,
    bytes: &[u8],
) -> Value {
    upload_pdf_with_classification(actor, request_id, title, "confidential", file_name, bytes).await
}

async fn upload_pdf_with_classification(
    actor: &UploadActor<'_>,
    request_id: &str,
    title: &str,
    classification: &str,
    file_name: &str,
    bytes: &[u8],
) -> Value {
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let mut query = url::form_urlencoded::Serializer::new(String::new());
    query
        .append_pair("workspaceId", actor.workspace)
        .append_pair("memberId", actor.member)
        .append_pair("requestId", request_id)
        .append_pair("title", title)
        .append_pair("classification", classification)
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
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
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
            "/api/trust-center/documents/{id}",
            "put",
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
            Method::PUT,
            "/api/trust-center/documents/missing",
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "publicTitle": "Updated title"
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
        "publicSummary": "Independent attestation report for 2026.",
        "confirmNonPublicDisclosure": true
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
            "publicTitle": "Different Title",
            "confirmNonPublicDisclosure": true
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
            "version": 1,
            "confirmNonPublicDisclosure": true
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
            "access",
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

    // Publish workspace B's document, create an in-use subprocessor in workspace B, and enable
    // subprocessors in both workspaces so cross-workspace isolation is exercised for both lists.
    let (status, pub_b) = call_json(
        &fx_a.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "requestId": "ws-b-pub",
            "documentId": doc_b_id,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_b}");
    let pub_b_id = pub_b["document"]["id"].as_str().unwrap().to_owned();

    let (status, sub_b) = call_json(
        &fx_a.app,
        Method::POST,
        "/api/vendors",
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "requestId": "ws-b-sub-create",
            "name": "Workspace B Private Subprocessor",
            "service": "Isolated workspace B hosting",
            "ownerMemberId": "noor",
            "dataShared": "none",
            "processingRole": "subprocessor",
            "country": "Germany"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{sub_b}");
    let sub_b_id = sub_b["vendor"]["id"].as_str().unwrap().to_owned();

    let (status, approved_b) = call_json(
        &fx_a.app,
        Method::POST,
        &format!("/api/vendors/{sub_b_id}/approval"),
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "requestId": "ws-b-sub-approve",
            "expectedRevision": 1,
            "approvedOn": fx_a.today.to_string()
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{approved_b}");

    let (status, in_use_b) = call_json(
        &fx_a.app,
        Method::POST,
        &format!("/api/vendors/{sub_b_id}/use"),
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "requestId": "ws-b-sub-use",
            "expectedRevision": 2
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{in_use_b}");

    let (status, settings_b) = call_json(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "subprocessorsEnabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings_b}");

    let (status, settings_a) = call_json(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": fx_a.workspace,
            "memberId": "priya",
            "subprocessorsEnabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings_a}");

    // Operator A cannot update workspace B's Trust Center settings: 404 byte-identical to missing.
    let (cross_set_status, _, cross_set_bytes) = send_raw(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "priya",
            "subprocessorsEnabled": false
        })),
    )
    .await;
    let (missing_set_status, _, missing_set_bytes) = send_raw(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": "no-such-workspace-id",
            "memberId": "priya",
            "subprocessorsEnabled": false
        })),
    )
    .await;
    assert_eq!(cross_set_status, StatusCode::NOT_FOUND);
    assert_eq!(missing_set_status, StatusCode::NOT_FOUND);
    assert_eq!(cross_set_bytes, missing_set_bytes);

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

    // Anonymous visitor on workspace A never sees workspace B's document or subprocessor and
    // cannot download workspace B's document; operator A's overview also excludes workspace B.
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
    assert_eq!(public_a["subprocessorsEnabled"], true);
    assert_eq!(public_a["subprocessors"], json!([]));

    let (status, overview_a) = call_json(
        &fx_a.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx_a.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview_a}");
    assert_eq!(overview_a["documents"], json!([]));
    assert_eq!(overview_a["subprocessors"], json!([]));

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

    // Workspace B's public Trust Center still lists its subprocessor and serves its document.
    let (status, public_b) = call_json(
        &fx_a.app,
        Method::GET,
        &format!("/api/public/trust-center/{workspace_b}"),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{public_b}");
    assert_eq!(public_b["subprocessorsEnabled"], true);
    let b_sub_names: Vec<&str> = public_b["subprocessors"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["name"].as_str().unwrap())
        .collect();
    assert_eq!(b_sub_names, ["Workspace B Private Subprocessor"]);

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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn trust_center_lists_are_not_truncated_by_a_fixed_cap() {
    const PUBLISHED_COUNT: i64 = 205;
    const WITHDRAWN_COUNT: i64 = 1;
    const SUBPROCESSOR_COUNT: i64 = 205;
    let total_docs = PUBLISHED_COUNT + WITHDRAWN_COUNT;
    let fx = fixture().await;

    sqlx::query(
        "INSERT INTO evidence_documents
             (workspace_id, title, classification, owner_member_id, created_by_member_id,
              request_id)
         SELECT $1, 'Attestation ' || g, 'confidential', 'priya', 'priya', 'cap-doc-' || g
         FROM generate_series(1, $2) AS g",
    )
    .bind(&fx.workspace)
    .bind(total_docs)
    .execute(&fx.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO evidence_document_versions
             (workspace_id, document_id, version, content_digest, size_bytes, content_type,
              file_name, uploaded_by_member_id, request_id)
         SELECT d.workspace_id, d.id, 1, repeat('a', 64), 1024, 'application/pdf',
                d.request_id || '.pdf', 'priya', d.request_id || '-v1'
         FROM evidence_documents d
         WHERE d.workspace_id = $1",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest, public_title,
              published_by_member_id, withdrawn_by_member_id, withdrawn_at, request_id)
         SELECT v.workspace_id,
                'pub_' || lpad(rn::text, 4, '0'),
                v.document_id,
                v.version,
                v.content_digest,
                d.title,
                'priya',
                CASE WHEN rn > $2 THEN 'priya' ELSE NULL END,
                CASE WHEN rn > $2 THEN statement_timestamp() ELSE NULL END,
                v.request_id || '-pub'
         FROM (
             SELECT v.*, row_number() OVER (ORDER BY v.document_id) AS rn
             FROM evidence_document_versions v
             WHERE v.workspace_id = $1
         ) v
         JOIN evidence_documents d
           ON (d.workspace_id, d.id) = (v.workspace_id, v.document_id)",
    )
    .bind(&fx.workspace)
    .bind(PUBLISHED_COUNT)
    .execute(&fx.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO vendors (workspace_id, created_by_member_id, request_id)
         SELECT $1, 'priya', 'cap-sub-' || g
         FROM generate_series(1, $2) AS g",
    )
    .bind(&fx.workspace)
    .bind(SUBPROCESSOR_COUNT)
    .execute(&fx.pool)
    .await
    .unwrap();

    sqlx::query(
        "INSERT INTO vendor_revisions
             (workspace_id, vendor_id, revision, change, name, service, owner_member_id,
              data_shared, processing_role, country, status, approved_by_member_id, approved_on,
              revised_by_member_id, request_id, request_digest)
         SELECT v.workspace_id,
                v.id,
                1,
                'in_use',
                'Subprocessor ' || lpad(row_number() OVER (ORDER BY v.id)::text, 3, '0'),
                'Managed hosting',
                'priya',
                'none',
                'subprocessor',
                'Ireland',
                'in_use',
                'priya',
                $2,
                'priya',
                v.request_id || '-rev1',
                decode(repeat('00', 32), 'hex')
         FROM vendors v
         WHERE v.workspace_id = $1",
    )
    .bind(&fx.workspace)
    .bind(fx.today)
    .execute(&fx.pool)
    .await
    .unwrap();

    let (status, settings) = call_json(
        &fx.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "subprocessorsEnabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings}");

    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["publishedCount"], PUBLISHED_COUNT);
    assert_eq!(overview["withdrawnCount"], WITHDRAWN_COUNT);
    assert_eq!(
        overview["documents"].as_array().unwrap().len(),
        usize::try_from(total_docs).unwrap()
    );
    assert_eq!(
        overview["subprocessors"].as_array().unwrap().len(),
        usize::try_from(SUBPROCESSOR_COUNT).unwrap()
    );

    let (status, public_page) = call_json(
        &fx.app,
        Method::GET,
        &format!("/api/public/trust-center/{}", fx.workspace),
        None,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{public_page}");
    assert_eq!(
        public_page["documents"].as_array().unwrap().len(),
        usize::try_from(PUBLISHED_COUNT).unwrap()
    );
    assert_eq!(
        public_page["subprocessors"].as_array().unwrap().len(),
        usize::try_from(SUBPROCESSOR_COUNT).unwrap()
    );
}

async fn waiting_on(pool: &PgPool, holder: i32) -> i64 {
    sqlx::query_scalar(
        "WITH RECURSIVE waiting(pid) AS (
             SELECT pid FROM pg_stat_activity WHERE $1 = ANY(pg_blocking_pids(pid))
             UNION
             SELECT activity.pid FROM pg_stat_activity activity
             JOIN waiting ON waiting.pid = ANY(pg_blocking_pids(activity.pid))
         )
         SELECT count(*) FROM waiting",
    )
    .bind(holder)
    .fetch_one(pool)
    .await
    .unwrap()
}

async fn until_waiting(pool: &PgPool, holder: i32, count: i64) {
    for _ in 0..400 {
        if waiting_on(pool, holder).await >= count {
            return;
        }
        tokio::time::sleep(std::time::Duration::from_millis(25)).await;
    }
    panic!("{count} calls never waited on backend {holder}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn concurrent_request_id_collision_returns_409_or_200_never_500() {
    let fx = fixture().await;
    let bytes_one = b"%PDF-1.7 first document bytes";
    let bytes_two = b"%PDF-1.7 second document bytes";
    let digest_one = hex_lower(Sha256::digest(bytes_one));
    let digest_two = hex_lower(Sha256::digest(bytes_two));

    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };
    let doc_one = upload_pdf(&actor, "race-doc-1", "Doc One", "doc-1.pdf", bytes_one).await;
    let doc_one_id: i64 = doc_one["document"]["id"].as_str().unwrap().parse().unwrap();
    let doc_two = upload_pdf(&actor, "race-doc-2", "Doc Two", "doc-2.pdf", bytes_two).await;
    let doc_two_id_str = doc_two["document"]["id"].as_str().unwrap().to_owned();
    let doc_two_id: i64 = doc_two_id_str.parse().unwrap();

    // Case 1: concurrent requestId collision for a DIFFERENT document must return 409, never 500.
    let mut tx_holder = fx.pool.begin().await.unwrap();
    let holder_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_holder)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest,
              public_title, public_summary, published_by_member_id, request_id)
         VALUES ($1, 'race_holder_pub_1', $2, 1, $3, 'Doc One', NULL, 'priya', 'race-reuse-req')",
    )
    .bind(&fx.workspace)
    .bind(doc_one_id)
    .bind(&digest_one)
    .execute(&mut *tx_holder)
    .await
    .unwrap();

    let app_clone = fx.app.clone();
    let cookie_clone = fx.operator.clone();
    let ws_clone = fx.workspace.clone();
    let doc_two_clone = doc_two_id_str.clone();
    let conflict_call = tokio::spawn(async move {
        call_json(
            &app_clone,
            Method::POST,
            "/api/trust-center/documents",
            Some(&cookie_clone),
            Some(json!({
                "workspaceId": ws_clone,
                "memberId": "priya",
                "requestId": "race-reuse-req",
                "documentId": doc_two_clone,
                "confirmNonPublicDisclosure": true
            })),
        )
        .await
    });

    until_waiting(&fx.pool, holder_pid, 1).await;
    tx_holder.commit().await.unwrap();

    let (status, body) = conflict_call.await.unwrap();
    assert_eq!(
        (status, body),
        (
            StatusCode::CONFLICT,
            json!({ "error": "request_id_reused" })
        )
    );

    // Case 2: concurrent identical replay hitting ON CONFLICT returns 200 OK with original record.
    let mut tx_replay = fx.pool.begin().await.unwrap();
    let replay_pid: i32 = sqlx::query_scalar("SELECT pg_backend_pid()")
        .fetch_one(&mut *tx_replay)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO trust_center_documents
             (workspace_id, id, document_id, document_version, content_digest,
              public_title, public_summary, published_by_member_id, withdrawn_by_member_id,
              withdrawn_at, request_id)
         VALUES ($1, 'race_replay_pub_2', $2, 1, $3, 'Doc Two Public', 'Replay summary',
                 'priya', 'priya', statement_timestamp(), 'race-replay-req')",
    )
    .bind(&fx.workspace)
    .bind(doc_two_id)
    .bind(&digest_two)
    .execute(&mut *tx_replay)
    .await
    .unwrap();

    let app_clone = fx.app.clone();
    let cookie_clone = fx.operator.clone();
    let ws_clone = fx.workspace.clone();
    let replay_call = tokio::spawn(async move {
        call_json(
            &app_clone,
            Method::POST,
            "/api/trust-center/documents",
            Some(&cookie_clone),
            Some(json!({
                "workspaceId": ws_clone,
                "memberId": "priya",
                "requestId": "race-replay-req",
                "documentId": doc_two_id_str,
                "publicTitle": "Doc Two Public",
                "publicSummary": "Replay summary",
                "confirmNonPublicDisclosure": true
            })),
        )
        .await
    });

    until_waiting(&fx.pool, replay_pid, 1).await;
    tx_replay.commit().await.unwrap();

    let (status, body) = replay_call.await.unwrap();
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["document"]["id"], "race_replay_pub_2");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn publish_requires_confirmation_and_records_disclosure_acknowledgement() {
    let fx = fixture().await;
    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };

    for classification in ["internal", "confidential", "restricted"] {
        let upload = upload_pdf_with_classification(
            &actor,
            &format!("upload-{classification}"),
            &format!("{classification} Report"),
            classification,
            &format!("{classification}-report.pdf"),
            format!("%PDF-1.7 {classification} report bytes").as_bytes(),
        )
        .await;
        let doc_id = upload["document"]["id"].as_str().unwrap().to_owned();

        // Omitting confirmNonPublicDisclosure is refused with 409 disclosure_confirmation_required.
        let (status, refused_omitted) = call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("pub-{classification}-omitted"),
                "documentId": doc_id
            })),
        )
        .await;
        assert_eq!(
            (status, refused_omitted),
            (
                StatusCode::CONFLICT,
                json!({ "error": "disclosure_confirmation_required" })
            ),
            "{classification} omitted"
        );

        // Passing confirmNonPublicDisclosure: false is also refused.
        let (status, refused_false) = call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("pub-{classification}-false"),
                "documentId": doc_id,
                "confirmNonPublicDisclosure": false
            })),
        )
        .await;
        assert_eq!(
            (status, refused_false),
            (
                StatusCode::CONFLICT,
                json!({ "error": "disclosure_confirmation_required" })
            ),
            "{classification} false"
        );

        // Nothing was published publicly and no publish activity event was written yet.
        let (status, public_before) = call_json(
            &fx.app,
            Method::GET,
            &format!("/api/public/trust-center/{}", fx.workspace),
            None,
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{public_before}");
        assert!(
            !public_before["documents"]
                .as_array()
                .unwrap()
                .iter()
                .any(|d| d["title"] == format!("{classification} Report")),
            "unconfirmed {classification} document leaked publicly: {public_before}"
        );

        // Explicitly confirming non-public disclosure publishes the document.
        let (status, published) = call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("pub-{classification}-confirmed"),
                "documentId": doc_id,
                "confirmNonPublicDisclosure": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{classification}: {published}");
        assert_eq!(published["document"]["status"], "published");

        // Replaying the same requestId without confirmation is still refused.
        let (status, replay_unconfirmed) = call_json(
            &fx.app,
            Method::POST,
            "/api/trust-center/documents",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "requestId": format!("pub-{classification}-confirmed"),
                "documentId": doc_id
            })),
        )
        .await;
        assert_eq!(
            (status, replay_unconfirmed),
            (
                StatusCode::CONFLICT,
                json!({ "error": "disclosure_confirmation_required" })
            ),
            "{classification} replay unconfirmed"
        );

        // Mutating evidence_documents.classification later must not alter the classification
        // recorded at publish time in the publish Activity event.
        if classification == "internal" {
            let numeric_id: i64 = doc_id.parse().unwrap();
            sqlx::query(
                "UPDATE evidence_documents
                 SET classification = 'restricted'
                 WHERE workspace_id = $1 AND id = $2",
            )
            .bind(&fx.workspace)
            .bind(numeric_id)
            .execute(&fx.pool)
            .await
            .unwrap();
        }
    }

    // Activity records who confirmed and the document's classification at the time of publish.
    let (status, activity) = call_json(
        &fx.app,
        Method::GET,
        "/api/workspace/activity?kind=trust_center_document_published",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    assert_eq!(events.len(), 3, "{activity}");

    for classification in ["internal", "confidential", "restricted"] {
        let title = format!("{classification} Report");
        let event = events
            .iter()
            .find(|e| e["documentTitle"] == title)
            .unwrap_or_else(|| panic!("missing publish event for {title}: {activity}"));
        assert_eq!(
            event["disclosureAcknowledgement"],
            json!({
                "confirmedBy": {
                    "id": "priya",
                    "displayName": "Priya Shah",
                    "active": true
                },
                "classification": classification
            }),
            "{title}: {event}"
        );
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn update_published_document_edits_metadata_and_bumps_version_in_place_without_withdrawal() {
    let fx = fixture().await;
    let v1_bytes = b"%PDF-1.7 SOC 2 Type II v1";
    let v2_bytes = b"%PDF-1.7 SOC 2 Type II v2 refreshed";
    let v3_bytes = b"%PDF-1.7 SOC 2 Type II v3 tombstoned";

    let actor = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };

    let uploaded = upload_pdf_with_classification(
        &actor,
        "upd-doc-v1",
        "SOC 2 Report",
        "internal",
        "soc2-v1.pdf",
        v1_bytes,
    )
    .await;
    let doc_id = uploaded["document"]["id"].as_str().unwrap().to_owned();

    upload_pdf_version(&actor, &doc_id, "upd-doc-v2", "soc2-v2.pdf", v2_bytes).await;
    upload_pdf_version(&actor, &doc_id, "upd-doc-v3", "soc2-v3.pdf", v3_bytes).await;

    // Publish version 1 initially.
    let (status, published) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-upd-v1",
            "documentId": doc_id,
            "version": 1,
            "publicTitle": "SOC 2 Typo",
            "publicSummary": "Initial summary",
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let pub_id = published["document"]["id"].as_str().unwrap().to_owned();
    let original_published_at = published["document"]["publishedAt"]
        .as_str()
        .unwrap()
        .to_owned();

    // 1. Metadata-only edit updates title and summary in place with no disclosure confirmation needed,
    //    no withdrawn tombstone, and unchanged v1 bytes.
    let (status, edited) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "publicTitle": "SOC 2 Type II Report",
            "publicSummary": "Corrected summary."
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{edited}");
    assert_eq!(edited["document"]["id"], pub_id);
    assert_eq!(edited["document"]["documentVersion"], 1);
    assert_eq!(edited["document"]["publicTitle"], "SOC 2 Type II Report");
    assert_eq!(edited["document"]["publicSummary"], "Corrected summary.");
    assert_eq!(edited["document"]["status"], "published");
    assert_eq!(edited["document"]["publishedAt"], original_published_at);
    assert_eq!(edited["document"]["publishedBy"]["id"], "priya");
    assert_eq!(edited["document"]["updatedBy"]["id"], "priya");
    assert!(edited["document"]["updatedAt"].is_string(), "{edited}");

    // Clearing summary with null removes it cleanly; blank title is rejected with 400.
    let (status, blank_title) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "publicTitle": "   "
        })),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST, "{blank_title}");

    let (status, cleared_summary) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "publicSummary": null
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{cleared_summary}");
    assert_eq!(
        cleared_summary["document"]["publicTitle"],
        "SOC 2 Type II Report"
    );
    assert!(cleared_summary["document"]["publicSummary"].is_null());
    let updated_at_after_clear = cleared_summary["document"]["updatedAt"]
        .as_str()
        .unwrap()
        .to_owned();

    // No-op edits (re-sending unchanged values or empty optional fields) succeed without mutating
    // updatedAt or writing an Activity entry.
    for noop_body in [
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 1,
            "publicTitle": "SOC 2 Type II Report",
            "publicSummary": null
        }),
        json!({
            "workspaceId": fx.workspace,
            "memberId": "priya"
        }),
    ] {
        let (status, noop) = call_json(
            &fx.app,
            Method::PUT,
            &format!("/api/trust-center/documents/{pub_id}"),
            Some(&fx.operator),
            Some(noop_body),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{noop}");
        assert_eq!(noop["document"]["updatedAt"], updated_at_after_clear);
    }

    // A title-only edit never records a disclosure acknowledgement even if the caller passes
    // confirmNonPublicDisclosure: true.
    let (status, title_only) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "publicTitle": "SOC 2 Type II Report (2026)",
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{title_only}");
    assert_eq!(
        title_only["document"]["publicTitle"],
        "SOC 2 Type II Report (2026)"
    );

    // 2. Bumping to version 2 on a non-public document without confirmation returns 409 and keeps v1.
    let (status, unconfirmed) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 2
        })),
    )
    .await;
    assert_eq!(
        (status, unconfirmed),
        (
            StatusCode::CONFLICT,
            json!({ "error": "disclosure_confirmation_required" })
        )
    );

    // Anonymous download still serves v1 bytes until confirmed.
    let download_url = format!(
        "/api/public/trust-center/{}/documents/{pub_id}/download",
        fx.workspace
    );
    let (status, _, bytes) = send_raw(&fx.app, Method::GET, &download_url, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, v1_bytes);

    // 3. Confirming disclosure bumps the same publication ID to version 2 with zero withdrawn rows.
    let (status, bumped) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 2,
            "publicSummary": "Updated for 2027.",
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bumped}");
    assert_eq!(bumped["document"]["id"], pub_id);
    assert_eq!(bumped["document"]["documentVersion"], 2);
    assert_eq!(bumped["document"]["fileName"], "soc2-v2.pdf");
    assert_eq!(
        bumped["document"]["publicTitle"],
        "SOC 2 Type II Report (2026)"
    );
    assert_eq!(bumped["document"]["publicSummary"], "Updated for 2027.");
    assert_eq!(bumped["document"]["status"], "published");
    assert_eq!(bumped["document"]["publishedBy"]["id"], "priya");
    assert_eq!(bumped["document"]["updatedBy"]["id"], "priya");

    // Activity records one initial publish and four distinct update events (zero for the two
    // no-op edits), naming changed fields and attaching disclosureAcknowledgement ONLY on the
    // non-public version switch.
    let (status, activity) = call_json(
        &fx.app,
        Method::GET,
        "/api/workspace/activity?kind=trust_center_document_published,trust_center_document_updated",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let events = activity["events"].as_array().unwrap();
    let published_events: Vec<&Value> = events
        .iter()
        .filter(|e| e["kind"] == "trust_center_document_published")
        .collect();
    assert_eq!(published_events.len(), 1, "{activity}");
    assert_eq!(published_events[0]["documentVersion"], 1);
    assert_eq!(
        published_events[0]["disclosureAcknowledgement"],
        json!({
            "confirmedBy": { "id": "priya", "displayName": "Priya Shah", "active": true },
            "classification": "internal"
        })
    );

    // Events are newest-first: [version+summary bump, title-only edit, summary clear, title+summary edit].
    let updated_events: Vec<&Value> = events
        .iter()
        .filter(|e| e["kind"] == "trust_center_document_updated")
        .collect();
    assert_eq!(updated_events.len(), 4, "{activity}");

    assert_eq!(updated_events[0]["documentVersion"], 2);
    assert_eq!(
        updated_events[0]["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["summary", "version"], "previousDocumentVersion": 1 })
    );
    assert_eq!(
        updated_events[0]["disclosureAcknowledgement"],
        json!({
            "confirmedBy": { "id": "priya", "displayName": "Priya Shah", "active": true },
            "classification": "internal"
        })
    );

    assert_eq!(updated_events[1]["documentVersion"], 1);
    assert_eq!(
        updated_events[1]["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["title"] })
    );
    assert!(
        updated_events[1].get("disclosureAcknowledgement").is_none(),
        "metadata-only edit must not carry disclosureAcknowledgement: {}",
        updated_events[1]
    );

    assert_eq!(updated_events[2]["documentVersion"], 1);
    assert_eq!(
        updated_events[2]["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["summary"] })
    );
    assert!(
        updated_events[2].get("disclosureAcknowledgement").is_none(),
        "{}",
        updated_events[2]
    );

    assert_eq!(updated_events[3]["documentVersion"], 1);
    assert_eq!(
        updated_events[3]["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["title", "summary"] })
    );
    assert!(
        updated_events[3].get("disclosureAcknowledgement").is_none(),
        "{}",
        updated_events[3]
    );

    // Anonymous visitor sees the updated metadata and downloads v2 bytes at the same URL.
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
    assert_eq!(docs[0]["title"], "SOC 2 Type II Report (2026)");
    assert_eq!(docs[0]["summary"], "Updated for 2027.");
    assert_eq!(docs[0]["fileName"], "soc2-v2.pdf");

    let (status, _, bytes) = send_raw(&fx.app, Method::GET, &download_url, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, v2_bytes);

    // Overview has 1 published document and 0 withdrawn tombstones.
    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["publishedCount"], 1);
    assert_eq!(overview["withdrawnCount"], 0);

    // 4. Switching to a tombstoned version returns 409 evidence_tombstoned.
    let numeric_doc_id: i64 = doc_id.parse().unwrap();
    sqlx::query(
        "UPDATE evidence_document_versions
         SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2 AND version = 3",
    )
    .bind(&fx.workspace)
    .bind(numeric_doc_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, tombstoned) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 3,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(
        (status, tombstoned),
        (
            StatusCode::CONFLICT,
            json!({ "error": "evidence_tombstoned" })
        )
    );

    // 5. Cross-workspace update returns byte-identical 404.
    let other_ws = access::random_token().unwrap();
    let other_cookie = sign_in_as(&fx.pool, &fx.app, &other_ws, "omar", Role::Operator, &[]).await;
    let (status_other, _, body_other) = send_raw(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&other_cookie),
        Some(json!({
            "workspaceId": other_ws,
            "memberId": "omar",
            "publicTitle": "Hijack"
        })),
    )
    .await;
    let (status_missing, _, body_missing) = send_raw(
        &fx.app,
        Method::PUT,
        "/api/trust-center/documents/does-not-exist",
        Some(&other_cookie),
        Some(json!({
            "workspaceId": other_ws,
            "memberId": "omar",
            "publicTitle": "Hijack"
        })),
    )
    .await;
    assert_eq!(status_other, StatusCode::NOT_FOUND);
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_other, body_missing);

    // 6. Withdrawn publications cannot be edited (409 conflict).
    let (status, withdrawn) = call_json(
        &fx.app,
        Method::POST,
        &format!("/api/trust-center/documents/{pub_id}/withdraw"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");

    let (status, edit_withdrawn) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "publicTitle": "Edit after withdraw"
        })),
    )
    .await;
    assert_eq!(
        (status, edit_withdrawn),
        (StatusCode::CONFLICT, json!({ "error": "conflict" }))
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn update_published_document_preserves_publisher_and_post_idempotency_across_operators() {
    let fx = fixture().await;
    let omar_cookie = sign_in_as(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "omar",
        Role::Operator,
        &[],
    )
    .await;
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'omar', 'Omar Haddad')
         ON CONFLICT (workspace_id, member_id) DO UPDATE SET display_name = EXCLUDED.display_name",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();

    let priya = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };

    let doc_a = upload_pdf_with_classification(
        &priya,
        "two-op-a-v1",
        "SOC 2 Report A",
        "confidential",
        "doc-a-v1.pdf",
        b"%PDF-1.7 doc-a-v1",
    )
    .await;
    let doc_a_id = doc_a["document"]["id"].as_str().unwrap().to_owned();
    upload_pdf_version(
        &priya,
        &doc_a_id,
        "two-op-a-v2",
        "doc-a-v2.pdf",
        b"%PDF-1.7 doc-a-v2",
    )
    .await;

    let doc_b = upload_pdf_with_classification(
        &priya,
        "two-op-b-v1",
        "ISO 27001 Certificate B",
        "internal",
        "doc-b-v1.pdf",
        b"%PDF-1.7 doc-b-v1",
    )
    .await;
    let doc_b_id = doc_b["document"]["id"].as_str().unwrap().to_owned();

    let doc_c = upload_pdf_with_classification(
        &priya,
        "two-op-c-v1",
        "Penetration Test Summary C",
        "restricted",
        "doc-c-v1.pdf",
        b"%PDF-1.7 doc-c-v1",
    )
    .await;
    let doc_c_id = doc_c["document"]["id"].as_str().unwrap().to_owned();
    upload_pdf_version(
        &priya,
        &doc_c_id,
        "two-op-c-v2",
        "doc-c-v2.pdf",
        b"%PDF-1.7 doc-c-v2",
    )
    .await;

    // Both operators publish different documents with the same per-member requestId ("pub-1").
    let (status, pub_a) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-1",
            "documentId": doc_a_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_a}");
    let pub_a_id = pub_a["document"]["id"].as_str().unwrap().to_owned();

    let (status, pub_b) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&omar_cookie),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "pub-1",
            "documentId": doc_b_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_b}");
    let pub_b_id = pub_b["document"]["id"].as_str().unwrap().to_owned();

    // Omar bumps Priya's Doc A to v2. Because published_by_member_id and request_id stay on Priya,
    // this does not collide with Omar's (workspace, 'omar', 'pub-1') row.
    let (status, bumped_a) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a_id}"),
        Some(&omar_cookie),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "version": 2,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bumped_a}");
    assert_eq!(bumped_a["document"]["documentVersion"], 2);
    assert_eq!(bumped_a["document"]["publishedBy"]["id"], "priya");
    assert_eq!(bumped_a["document"]["updatedBy"]["id"], "omar");
    assert!(bumped_a["document"]["updatedAt"].is_string(), "{bumped_a}");

    // Omar's own POST idempotency replay for Doc B still returns 200 with pub_b_id.
    let (status, omar_replay) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&omar_cookie),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "requestId": "pub-1",
            "documentId": doc_b_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{omar_replay}");
    assert_eq!(omar_replay["document"]["id"], pub_b_id);

    // A late retry of Priya's original POST ("pub-1", v1) still hits Priya's row and is refused
    // with 409 request_id_reused instead of publishing a duplicate active v1 row alongside v2.
    let (status, priya_retry_a) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-1",
            "documentId": doc_a_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(
        (status, priya_retry_a),
        (
            StatusCode::CONFLICT,
            json!({ "error": "request_id_reused" })
        )
    );

    // Even when Omar has not used the same requestId, bumping Priya's Doc C keeps Priya's
    // (published_by_member_id, request_id) intact so a late retry of Priya's POST never creates a
    // second active publication row.
    let (status, pub_c) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-priya-only",
            "documentId": doc_c_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_c}");
    let pub_c_id = pub_c["document"]["id"].as_str().unwrap().to_owned();

    let (status, bumped_c) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_c_id}"),
        Some(&omar_cookie),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "version": 2,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bumped_c}");
    assert_eq!(bumped_c["document"]["publishedBy"]["id"], "priya");
    assert_eq!(bumped_c["document"]["updatedBy"]["id"], "omar");

    let (status, priya_retry_c) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "pub-priya-only",
            "documentId": doc_c_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(
        (status, priya_retry_c),
        (
            StatusCode::CONFLICT,
            json!({ "error": "request_id_reused" })
        )
    );

    let (status, overview) = call_json(
        &fx.app,
        Method::GET,
        "/api/trust-center",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    assert_eq!(overview["publishedCount"], 3, "{overview}");

    // Activity attributes the in-place version updates and disclosure acknowledgements to Omar.
    let (status, activity) = call_json(
        &fx.app,
        Method::GET,
        "/api/workspace/activity?kind=trust_center_document_updated",
        Some(&fx.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{activity}");
    let updated = activity["events"].as_array().unwrap();
    assert_eq!(updated.len(), 2, "{activity}");
    let doc_a_event = updated
        .iter()
        .find(|e| e["documentId"] == doc_a_id)
        .expect("missing update event for Doc A");
    assert_eq!(doc_a_event["memberId"], "omar");
    assert_eq!(doc_a_event["documentVersion"], 2);
    assert_eq!(
        doc_a_event["trustCenterDocumentUpdate"],
        json!({ "changedFields": ["version"], "previousDocumentVersion": 1 })
    );
    assert_eq!(
        doc_a_event["disclosureAcknowledgement"],
        json!({
            "confirmedBy": { "id": "omar", "displayName": "Omar Haddad", "active": true },
            "classification": "confidential"
        })
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn update_published_document_refuses_conflicts_invalid_versions_and_actor_mismatch() {
    let fx = fixture().await;
    let priya = UploadActor {
        app: &fx.app,
        workspace: &fx.workspace,
        member: "priya",
        cookie: &fx.operator,
    };

    let doc_a = upload_pdf_with_classification(
        &priya,
        "refuse-a-v1",
        "Policy A",
        "internal",
        "policy-a-v1.pdf",
        b"%PDF-1.7 policy-a-v1",
    )
    .await;
    let doc_a_id = doc_a["document"]["id"].as_str().unwrap().to_owned();
    upload_pdf_version(
        &priya,
        &doc_a_id,
        "refuse-a-v2",
        "policy-a-v2.pdf",
        b"%PDF-1.7 policy-a-v2",
    )
    .await;

    // Another document in the same workspace has version 3 (Doc A only has versions 1 and 2).
    let doc_b = upload_pdf_with_classification(
        &priya,
        "refuse-b-v1",
        "Policy B",
        "internal",
        "policy-b-v1.pdf",
        b"%PDF-1.7 policy-b-v1",
    )
    .await;
    let doc_b_id = doc_b["document"]["id"].as_str().unwrap().to_owned();
    upload_pdf_version(
        &priya,
        &doc_b_id,
        "refuse-b-v2",
        "policy-b-v2.pdf",
        b"%PDF-1.7 policy-b-v2",
    )
    .await;
    upload_pdf_version(
        &priya,
        &doc_b_id,
        "refuse-b-v3",
        "policy-b-v3.pdf",
        b"%PDF-1.7 policy-b-v3",
    )
    .await;

    // Another workspace has a document with version 4 (not present in fx.workspace).
    let other_ws = access::random_token().unwrap();
    let other_cookie = sign_in_as(&fx.pool, &fx.app, &other_ws, "noor", Role::Operator, &[]).await;
    let noor = UploadActor {
        app: &fx.app,
        workspace: &other_ws,
        member: "noor",
        cookie: &other_cookie,
    };
    let doc_other = upload_pdf_with_classification(
        &noor,
        "refuse-other-v1",
        "Other Workspace Policy",
        "internal",
        "other-v1.pdf",
        b"%PDF-1.7 other-v1",
    )
    .await;
    let doc_other_id = doc_other["document"]["id"].as_str().unwrap().to_owned();
    for (req, name, bytes) in [
        ("refuse-other-v2", "other-v2.pdf", b"%PDF-1.7 other-v2"),
        ("refuse-other-v3", "other-v3.pdf", b"%PDF-1.7 other-v3"),
        ("refuse-other-v4", "other-v4.pdf", b"%PDF-1.7 other-v4"),
    ] {
        upload_pdf_version(&noor, &doc_other_id, req, name, bytes).await;
    }

    // Publish both v1 and v2 of Doc A as two active publications.
    let (status, pub_a1) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "refuse-pub-a1",
            "documentId": doc_a_id,
            "version": 1,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_a1}");
    let pub_a1_id = pub_a1["document"]["id"].as_str().unwrap().to_owned();

    let (status, pub_a2) = call_json(
        &fx.app,
        Method::POST,
        "/api/trust-center/documents",
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "requestId": "refuse-pub-a2",
            "documentId": doc_a_id,
            "version": 2,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pub_a2}");

    // 1. 409 document_already_published when bumping Row A1 onto v2 already published by Row A2.
    let (status, already_pub) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a1_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 2,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(
        (status, already_pub),
        (
            StatusCode::CONFLICT,
            json!({ "error": "document_already_published" })
        )
    );

    // 2. 404 not_found (byte-identical) when target version does not exist on Doc A, exists only
    //    on another document in the same workspace (v3), or exists only in another workspace (v4).
    let (status_missing_v, _, body_missing_v) = send_raw(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a1_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "priya",
            "version": 99,
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status_missing_v, StatusCode::NOT_FOUND);

    for foreign_version in [3, 4] {
        let (status, _, body) = send_raw(
            &fx.app,
            Method::PUT,
            &format!("/api/trust-center/documents/{pub_a1_id}"),
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "version": foreign_version,
                "confirmNonPublicDisclosure": true
            })),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND, "version {foreign_version}");
        assert_eq!(body, body_missing_v, "version {foreign_version}");
    }

    // 3. 400 invalid_request for version <= 0.
    for bad_version in [0, -1] {
        let (status, body) = call_json(
            &fx.app,
            Method::PUT,
            &format!("/api/trust-center/documents/{pub_a1_id}"),
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "version": bad_version
            })),
        )
        .await;
        assert_eq!(
            (status, body),
            (
                StatusCode::BAD_REQUEST,
                json!({ "error": "invalid_request" })
            ),
            "version {bad_version}"
        );
    }

    // 4. Actor and workspace binding refusals: wrong memberId -> 403 session_binding_mismatch;
    //    wrong workspaceId (including another real workspace) -> byte-identical 404.
    let (status, wrong_member) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a1_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "publicTitle": "Spoofed actor"
        })),
    )
    .await;
    assert_eq!(
        (status, wrong_member),
        (
            StatusCode::FORBIDDEN,
            json!({ "error": "session_binding_mismatch" })
        )
    );

    let (status_wrong_ws, _, body_wrong_ws) = send_raw(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a1_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": other_ws,
            "memberId": "priya",
            "publicTitle": "Wrong workspace"
        })),
    )
    .await;
    let (status_unknown_ws, _, body_unknown_ws) = send_raw(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a1_id}"),
        Some(&fx.operator),
        Some(json!({
            "workspaceId": "nonexistent-workspace",
            "memberId": "priya",
            "publicTitle": "Unknown workspace"
        })),
    )
    .await;
    assert_eq!(status_wrong_ws, StatusCode::NOT_FOUND);
    assert_eq!(status_unknown_ws, StatusCode::NOT_FOUND);
    assert_eq!(body_wrong_ws, body_unknown_ws);
}

mod access_requests;

mod extras;

mod branding;
