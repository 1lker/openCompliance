use open_compliance_core::canonical_json::hex_lower;
use std::{os::unix::fs::PermissionsExt, path::Path};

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

/// Leaves the workspace's Trust Center open while its settings were never saved, as for a workspace
/// that existed before new ones started closed.
async fn open_by_default(pool: &PgPool, workspace: &str) {
    sqlx::query("UPDATE workspaces SET trust_center_open_by_default = true WHERE id = $1")
        .bind(workspace)
        .execute(pool)
        .await
        .unwrap();
}

async fn fixture() -> Fixture {
    fixture_on(pool().await).await
}

async fn fixture_on(pool: PgPool) -> Fixture {
    let store_dir = tempfile::tempdir().unwrap();
    std::fs::set_permissions(store_dir.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(store_dir.path().to_path_buf()).unwrap();
    let app = router_with_store(&pool, Some(store), false);
    let workspace = access::random_token().unwrap();
    let operator = sign_in_as(&pool, &app, &workspace, "priya", Role::Operator, &[]).await;
    open_by_default(&pool, &workspace).await;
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

/// `updatedAt` of the Trust Center settings as `cookie`'s member reads them now.
async fn settings_version(app: &Router, cookie: &str) -> Value {
    let (status, overview) =
        call_json(app, Method::GET, "/api/trust-center", Some(cookie), None).await;
    assert_eq!(status, StatusCode::OK, "{overview}");
    overview["settings"]["updatedAt"].clone()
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn operator_routes_refuse_anonymous_external_roles_and_non_program_presets() {
    let fx = fixture().await;
    let routes = [
        (Method::GET, "/api/trust-center", None),
        (Method::GET, "/api/trust-center/updates", None),
        (Method::POST, "/api/trust-center/updates", Some(json!({}))),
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
        (Method::GET, "/api/trust-center/policies", None),
        (
            Method::PUT,
            "/api/trust-center/policies/1",
            Some(json!({
                "workspaceId": fx.workspace,
                "memberId": "priya",
                "revision": 1,
                "automaticUpdates": true
            })),
        ),
        (
            Method::POST,
            "/api/trust-center/policies/1/withdraw",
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

    // A contributor whose custom role adds program management reads no uploaded documents, so they
    // can name none either: to publish it, to publish another version of it, or to open it to all.
    let operator = UploadActor {
        app: &fx.app,
        cookie: &fx.operator,
        workspace: &fx.workspace,
        member: "priya",
    };
    let stored = upload_pdf(
        &operator,
        "narrow-1",
        "Board minutes",
        "minutes.pdf",
        &one_page_pdf("One"),
    )
    .await;
    let document = stored["document"]["id"].as_str().unwrap();
    upload_pdf_version(
        &operator,
        document,
        "narrow-2",
        "minutes-2.pdf",
        &one_page_pdf("Two"),
    )
    .await;
    let nora = sign_in_as(
        &fx.pool,
        &fx.app,
        &fx.workspace,
        "nora",
        Role::Operator,
        &[Preset::Contributor],
    )
    .await;
    sqlx::query(
        "WITH added AS (
            INSERT INTO workspace_custom_roles (workspace_id, name, grants)
            VALUES ($1, 'Program', $2) RETURNING id
         )
         UPDATE workspace_members SET custom_role_id = (SELECT id FROM added)
         WHERE workspace_id = $1 AND member_id = 'nora'",
    )
    .bind(&fx.workspace)
    .bind(json!([{"capability":"program_management","reach":"workspace"}]))
    .execute(&fx.pool)
    .await
    .unwrap();
    let missing = (StatusCode::NOT_FOUND, json!({ "error": "not_found" }));
    let post = async |cookie: &str, path: &str, body: Value| {
        call_json(&fx.app, Method::POST, path, Some(cookie), Some(body)).await
    };
    let file = format!("/api/documents/{document}/versions/1/download");
    let (status, _) = call_json(&fx.app, Method::GET, &file, Some(&nora), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);

    let publish = |member: &str, access: &str| {
        json!({"workspaceId":fx.workspace,"memberId":member,"requestId":format!("p-{member}"),
            "documentId":document,"version":1,"access":access,"confirmNonPublicDisclosure":true})
    };
    let path = "/api/trust-center/documents";
    assert_eq!(post(&nora, path, publish("nora", "public")).await, missing);
    let (status, published) = post(&fx.operator, path, publish("priya", "on_request")).await;
    assert_eq!(status, StatusCode::CREATED, "{published}");
    let published = &published["document"];
    let one = format!("{path}/{}", published["id"].as_str().unwrap());
    for change in [json!({"version":2}), json!({"access":"public"})] {
        let mut body = json!({"workspaceId":fx.workspace,"memberId":"nora",
            "expectedUpdatedAt":published["updatedAt"],"confirmNonPublicDisclosure":true});
        body.as_object_mut()
            .unwrap()
            .extend(change.as_object().unwrap().clone());
        assert_eq!(
            call_json(&fx.app, Method::PUT, &one, Some(&nora), Some(body)).await,
            missing
        );
    }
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
            "catalogVendorId": "amazon-web-services",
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
            "expectedUpdatedAt": null,
            "subprocessorsEnabled": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings_b}");

    let first_version_b = settings_b["settings"]["updatedAt"].clone();

    // Workspace B is new, so its page is closed: publishing a document and saving other settings
    // opened nothing. It opens when an operator says so.
    assert_eq!(settings_b["settings"]["publicVisible"], false);
    for uri in [
        format!("/api/public/trust-center/{workspace_b}"),
        format!("/api/public/trust-center/{workspace_b}/documents/{pub_b_id}/download"),
    ] {
        let (status, _) = call_json(&fx_a.app, Method::GET, &uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    }
    let (status, settings_b) = call_json(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&operator_b),
        Some(json!({
            "workspaceId": workspace_b,
            "memberId": "noor",
            "expectedUpdatedAt": settings_b["settings"]["updatedAt"],
            "subprocessorsEnabled": true,
            "publicVisible": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{settings_b}");

    // A save on settings that changed since they were read is refused and changes nothing.
    for stale in [Value::Null, first_version_b] {
        let (status, refused) = call_json(
            &fx_a.app,
            Method::PUT,
            "/api/trust-center/settings",
            Some(&operator_b),
            Some(json!({
                "workspaceId": workspace_b,
                "memberId": "noor",
                "expectedUpdatedAt": stale,
                "subprocessorsEnabled": false,
                "publicVisible": false
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{refused}");
        assert_eq!(refused["error"], "revision_changed");
    }
    let (status, overview_b) = call_json(
        &fx_a.app,
        Method::GET,
        "/api/trust-center",
        Some(&operator_b),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{overview_b}");
    assert_eq!(overview_b["settings"], settings_b["settings"]);

    let (status, settings_a) = call_json(
        &fx_a.app,
        Method::PUT,
        "/api/trust-center/settings",
        Some(&fx_a.operator),
        Some(json!({
            "workspaceId": fx_a.workspace,
            "memberId": "priya",
            "expectedUpdatedAt": null,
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
    // The record was started from a catalog vendor and is published under another name, so the
    // public page must not name that vendor through its logo.
    assert_eq!(public_b["subprocessors"][0]["catalogVendorId"], Value::Null);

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

    // One address has only so many files open at a time; others still get theirs, and so does it
    // once a file has arrived.
    let open = async |address: [u8; 4]| {
        let request = Request::get(format!(
            "/api/public/trust-center/{workspace_b}/documents/{pub_b_id}/download"
        ))
        .extension(axum::extract::ConnectInfo(std::net::SocketAddr::from((
            address, 443,
        ))))
        .body(Body::empty())
        .unwrap();
        fx_a.app.clone().oneshot(request).await.unwrap()
    };
    let mut opened = Vec::new();
    let refused = loop {
        let response = open([8, 8, 8, 8]).await;
        if response.status() != StatusCode::OK {
            break response.status();
        }
        opened.push(response);
        assert!(opened.len() < 1_000, "one address opens files without end");
    };
    assert_eq!(refused, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(open([9, 9, 9, 9]).await.status(), StatusCode::OK);
    opened.pop();
    assert_eq!(open([8, 8, 8, 8]).await.status(), StatusCode::OK);
    drop(opened);

    public_policies_follow_the_revision_in_force(&fx_a, &workspace_b, &operator_b).await;
}

/// A small PNG file.
fn picture() -> Vec<u8> {
    base64::Engine::decode(
        &base64::engine::general_purpose::STANDARD,
        "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAIAAACQd1PeAAAADElEQVR4nGP4z8AAAAMBAQDJ/pLvAAAAAElFTkSuQmCC",
    )
    .unwrap()
}

/// Records the next revision of `policy`, approved and taking effect `days` from today; a draft
/// without `days`.
async fn policy_revision(pool: &PgPool, workspace: &str, policy: i64, days: Option<i32>) -> i32 {
    let revision: i32 = sqlx::query_scalar(
        "INSERT INTO program_policy_revisions
             (workspace_id, policy_id, revision, title, content, created_by_member_id, request_id)
         SELECT $1, $2, head.next, 'Access policy ' || head.next, $3, 'noor',
                CASE WHEN head.next > 1 THEN 'revision-' || head.next END
         FROM (SELECT COALESCE(max(revision), 0) + 1 AS next FROM program_policy_revisions
               WHERE workspace_id = $1 AND policy_id = $2) head
         RETURNING revision",
    )
    .bind(workspace)
    .bind(policy)
    .bind(format!(
        "The [runbook](https://intranet.example.com)\n\n![Flow](picture:{}/60x20)",
        hex_lower(Sha256::digest(picture()))
    ))
    .fetch_one(pool)
    .await
    .unwrap();
    if let Some(days) = days {
        approve_policy_revision(pool, workspace, policy, revision, days).await;
    }
    revision
}

async fn approve_policy_revision(
    pool: &PgPool,
    workspace: &str,
    policy: i64,
    revision: i32,
    days: i32,
) {
    sqlx::query(
        "INSERT INTO program_policy_reviews
             (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
         VALUES ($1, $2, $3, 'approved', 'Read', 'noor', 'review-' || $3)",
    )
    .bind(workspace)
    .bind(policy)
    .bind(revision)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "INSERT INTO program_policy_publications
             (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
         VALUES ($1, $2, $3, 'noor', 'publish-' || $3, {TODAY_UTC} + $4::int)"
    )))
    .bind(workspace)
    .bind(policy)
    .bind(revision)
    .bind(days)
    .execute(pool)
    .await
    .unwrap();
}

/// A policy is public only once a member chose it, only in its revision in force, and a later
/// revision only with the member's word; another workspace neither publishes nor reads it.
async fn public_policies_follow_the_revision_in_force(
    fx: &Fixture,
    workspace: &str,
    operator: &str,
) {
    let policy: i64 = sqlx::query_scalar(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, request_id, owner_member_id)
         VALUES ($1, 'noor', 'public-policy', 'noor') RETURNING id",
    )
    .bind(workspace)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    // The picture the texts of `policy_revision` name.
    sqlx::query(
        "INSERT INTO policy_pictures (workspace_id, digest, media_type, bytes)
         VALUES ($1, $2, 'image/png', $3)",
    )
    .bind(workspace)
    .bind(hex_lower(Sha256::digest(picture())))
    .bind(picture())
    .execute(&fx.pool)
    .await
    .unwrap();
    let path = format!("/api/trust-center/policies/{policy}");
    let page = format!("/api/public/trust-center/{workspace}");
    let publish = async |revision: i32, automatic: bool, seen: &Value| {
        let body = json!({"workspaceId":workspace,"memberId":"noor","revision":revision,
            "automaticUpdates":automatic,"expectedUpdatedAt":seen});
        call_json(&fx.app, Method::PUT, &path, Some(operator), Some(body)).await
    };
    let shown = async || {
        let (status, body) = call_json(&fx.app, Method::GET, &page, None, None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["policies"]
            .as_array()
            .unwrap()
            .iter()
            .map(|policy| policy["revision"].as_i64().unwrap())
            .collect::<Vec<_>>()
    };
    let changed = async || {
        let (_, body) = call_json(&fx.app, Method::GET, &page, None, None).await;
        let at = body["updatedAt"].as_str().unwrap();
        chrono::DateTime::parse_from_rfc3339(at).unwrap()
    };
    let state = async || {
        let uri = "/api/trust-center/policies";
        let (status, body) = call_json(&fx.app, Method::GET, uri, Some(operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["policies"][0]["status"].clone()
    };
    let scheduled = async || {
        let uri = "/api/trust-center/policies";
        let (_, body) = call_json(&fx.app, Method::GET, uri, Some(operator), None).await;
        body["policies"][0]["scheduledRevision"].clone()
    };

    let told = async || {
        let (_, body) = call_json(
            &fx.app,
            Method::GET,
            "/api/program/policies",
            Some(operator),
            None,
        )
        .await;
        body["policies"][0]["trustCenter"].clone()
    };

    // A draft can't be published, and a policy in force is not public until somebody chooses it.
    let first = policy_revision(&fx.pool, workspace, policy, None).await;
    let (status, refused) = publish(first, true, &Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "policy_revision_not_in_force");
    approve_policy_revision(&fx.pool, workspace, policy, first, 0).await;
    assert!(shown().await.is_empty());
    assert_eq!(state().await, "not_public");

    // What later revisions do is the member's to say: leaving it out is refused.
    let unsaid = json!({"workspaceId":workspace,"memberId":"noor","revision":first});
    let (status, _) = call_json(&fx.app, Method::PUT, &path, Some(operator), Some(unsaid)).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);

    // Another workspace's policy answers like a missing one.
    let foreign = json!({"workspaceId":fx.workspace,"memberId":"priya","revision":first,
        "automaticUpdates":true});
    let missing = "/api/trust-center/policies/999999999";
    for suffix in ["", "/withdraw"] {
        let (method, body) = if suffix.is_empty() {
            (Method::PUT, foreign.clone())
        } else {
            let actor = json!({"workspaceId":fx.workspace,"memberId":"priya"});
            (Method::POST, actor)
        };
        let mut answers = Vec::new();
        for target in [path.as_str(), missing] {
            let uri = format!("{target}{suffix}");
            let (status, _, bytes) = send_raw(
                &fx.app,
                method.clone(),
                &uri,
                Some(&fx.operator),
                Some(body.clone()),
            )
            .await;
            assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
            answers.push(bytes);
        }
        assert_eq!(answers[0], answers[1]);
    }

    // Published by hand: a draft and a scheduled revision change nothing, and a revision that took
    // effect takes the policy off the page until somebody publishes it.
    let (status, published) = publish(first, false, &Value::Null).await;
    assert_eq!(status, StatusCode::OK, "{published}");
    assert_eq!(shown().await, [i64::from(first)]);
    let (_, body) = call_json(&fx.app, Method::GET, &page, None, None).await;
    let file = body["policies"][0]["downloadPath"].as_str().unwrap();
    let (status, headers, bytes) = send_raw(&fx.app, Method::GET, file, None, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers[header::CONTENT_TYPE], "application/pdf");
    // A link shows its text; the address of an internal page stays inside the workspace.
    let file_read = lopdf::Document::load_mem(&bytes).unwrap();
    let printed = file_read.extract_text(&[1]).unwrap();
    // Its picture is in the file, not only the picture's description.
    let first_page = file_read.get_pages()[&1];
    assert_eq!(file_read.get_page_images(first_page).unwrap().len(), 1);
    assert!(printed.contains("runbook"), "{printed}");
    assert!(!printed.contains("intranet"), "{printed}");
    let elsewhere = file.replace(workspace, &fx.workspace);
    let gone = async |uri: &str| {
        let (status, _, _) = send_raw(&fx.app, Method::GET, uri, None, None).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{uri}");
    };
    gone(&elsewhere).await;
    let second = policy_revision(&fx.pool, workspace, policy, None).await;
    assert_eq!(shown().await, [i64::from(first)]);
    let published_at = changed().await;
    assert_eq!(told().await, "manual");
    approve_policy_revision(&fx.pool, workspace, policy, second, 1).await;
    assert_eq!(shown().await, [i64::from(first)]);
    assert_eq!(changed().await, published_at);
    assert_eq!(scheduled().await, second);
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE program_policy_publications SET effective_from = {TODAY_UTC}
         WHERE workspace_id = $1 AND policy_id = $2 AND revision = $3"
    )))
    .bind(workspace)
    .bind(policy)
    .bind(second)
    .execute(&fx.pool)
    .await
    .unwrap();
    assert!(shown().await.is_empty());
    assert_eq!(state().await, "waiting_for_revision");
    assert_eq!(told().await, "waiting");
    let taken_off_at = changed().await;
    assert!(taken_off_at > published_at);
    gone(file).await;

    // A change based on what somebody else changed since is refused.
    let (status, stale) = publish(second, true, &Value::Null).await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "revision_changed");

    // Published with the word that later revisions follow, the next one is public on its own.
    let (status, followed) = publish(second, true, &published["policy"]["updatedAt"]).await;
    assert_eq!(status, StatusCode::OK, "{followed}");
    let followed_at = changed().await;
    assert!(followed_at > taken_off_at);
    let third = policy_revision(&fx.pool, workspace, policy, Some(0)).await;
    assert_eq!(shown().await, [i64::from(third)]);
    assert!(changed().await > followed_at);
    let (status, _, _) = send_raw(&fx.app, Method::GET, file, None, None).await;
    assert_eq!(status, StatusCode::OK);

    // Withdrawn, it stays off the page whatever takes effect, and publishing it is a new choice.
    let actor = json!({"workspaceId":workspace,"memberId":"noor"});
    let withdraw = format!("{path}/withdraw");
    let (status, withdrawn) = call_json(
        &fx.app,
        Method::POST,
        &withdraw,
        Some(operator),
        Some(actor),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    let withdrawn_at = changed().await;
    let fourth = policy_revision(&fx.pool, workspace, policy, Some(0)).await;
    assert!(shown().await.is_empty());
    assert_eq!(changed().await, withdrawn_at);
    gone(file).await;
    let (status, again) = publish(fourth, true, &withdrawn["policy"]["updatedAt"]).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(shown().await, [i64::from(fourth)]);
    let kinds: Vec<(String, i32)> = sqlx::query_as(
        "SELECT kind, policy_revision FROM access_events
         WHERE workspace_id = $1 AND policy_id = $2 ORDER BY id",
    )
    .bind(workspace)
    .bind(policy)
    .fetch_all(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        kinds,
        [
            ("trust_center_policy_published".to_owned(), first),
            ("trust_center_policy_updated".to_owned(), second),
            ("trust_center_policy_withdrawn".to_owned(), third),
            ("trust_center_policy_published".to_owned(), fourth),
        ]
    );

    // A retired policy has no text in force, and a closed page serves none of its files.
    sqlx::query(
        "UPDATE program_policies SET retired_at = statement_timestamp(),
             retired_by_member_id = 'noor', retirement_request_id = 'retire'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(policy)
    .execute(&fx.pool)
    .await
    .unwrap();
    assert!(shown().await.is_empty());
    assert_eq!(state().await, "not_in_force");
    gone(file).await;
    sqlx::query(
        "UPDATE program_policies SET retired_at = NULL, retired_by_member_id = NULL,
             retirement_request_id = NULL
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(policy)
    .execute(&fx.pool)
    .await
    .unwrap();
    assert_eq!(shown().await, [i64::from(fourth)]);

    // One address has its share of the files the server writes, and leaves the rest to others. A
    // file that is written already does not count.
    let from = async |address: [u8; 4]| {
        let peer = std::net::SocketAddr::from((address, 443));
        let app = fx
            .app
            .clone()
            .layer(axum::Extension(axum::extract::ConnectInfo(peer)));
        send_raw(&app, Method::GET, file, None, None).await.0
    };
    // The file prints the workspace's name beside its logo, so a new name is a new file.
    let renamed = async |name: String| {
        sqlx::query("UPDATE workspaces SET display_name = $2 WHERE id = $1")
            .bind(workspace)
            .bind(name)
            .execute(&fx.pool)
            .await
            .unwrap();
    };
    for written in 0..300 {
        renamed(format!("Name {written}")).await;
        assert_eq!(from([8, 8, 8, 8]).await, StatusCode::OK);
        assert_eq!(from([8, 8, 8, 8]).await, StatusCode::OK);
    }
    renamed("Another name".to_owned()).await;
    assert_eq!(from([8, 8, 8, 8]).await, StatusCode::TOO_MANY_REQUESTS);
    assert_eq!(from([9, 9, 9, 9]).await, StatusCode::OK);
    assert_eq!(from([8, 8, 8, 8]).await, StatusCode::OK);

    assert_eq!(told().await, "automatic");
    sqlx::query("UPDATE trust_center_settings SET public_visible = false WHERE workspace_id = $1")
        .bind(workspace)
        .execute(&fx.pool)
        .await
        .unwrap();
    gone(&page).await;
    gone(file).await;
    assert_eq!(told().await, "hidden_automatic");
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
            "expectedUpdatedAt": null,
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
        &one_page_pdf("doc-a-v2"),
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

    // Omar bumps Priya's Doc A to v2 and shares it on request only. Because
    // published_by_member_id and request_id stay on Priya, this does not collide with Omar's
    // (workspace, 'omar', 'pub-1') row.
    let (status, bumped_a) = call_json(
        &fx.app,
        Method::PUT,
        &format!("/api/trust-center/documents/{pub_a_id}"),
        Some(&omar_cookie),
        Some(json!({
            "workspaceId": fx.workspace,
            "memberId": "omar",
            "version": 2,
            "access": "on_request",
            "validUntil": "2099-12-31",
            "expectedUpdatedAt": pub_a["document"]["publishedAt"],
            "confirmNonPublicDisclosure": true
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{bumped_a}");
    assert_eq!(bumped_a["document"]["documentVersion"], 2);
    assert_eq!(bumped_a["document"]["validUntil"], "2099-12-31");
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
            "expectedUpdatedAt": pub_c["document"]["publishedAt"],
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
        json!({ "changedFields": ["version", "access", "valid_until"], "previousDocumentVersion": 1 })
    );
    assert_eq!(
        doc_a_event["disclosureAcknowledgement"],
        json!({
            "confirmedBy": { "id": "omar", "displayName": "Omar Haddad", "active": true },
            "classification": "confidential"
        })
    );

    // Opening a document shared on request to everyone needs the same acknowledgement, also when
    // its version stays, and records who gave it.
    sqlx::query(
        "UPDATE trust_center_documents SET access = 'on_request' WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let pub_c_path = format!("/api/trust-center/documents/{pub_c_id}");
    let published_at = &pub_c["document"]["publishedAt"];
    let updated_at = &bumped_c["document"]["updatedAt"];
    let open_to_all = |confirm: bool, expected: &Value| {
        call_json(
            &fx.app,
            Method::PUT,
            &pub_c_path,
            Some(&omar_cookie),
            Some(json!({
                "workspaceId": fx.workspace, "memberId": "omar", "access": "public",
                "confirmNonPublicDisclosure": confirm, "expectedUpdatedAt": expected,
            })),
        )
    };
    // An acknowledgement counts only for the state it was given for.
    for (confirm, expected, status, error) in [
        (
            false,
            updated_at,
            StatusCode::CONFLICT,
            "disclosure_confirmation_required",
        ),
        (
            true,
            &Value::Null,
            StatusCode::BAD_REQUEST,
            "invalid_request",
        ),
        (true, published_at, StatusCode::CONFLICT, "revision_changed"),
    ] {
        assert_eq!(
            open_to_all(confirm, expected).await,
            (status, json!({ "error": error }))
        );
    }
    let row = || async {
        sqlx::query_as::<_, (String, Option<String>)>(
            "SELECT access, disclosure_confirmed_by_member_id FROM trust_center_documents
             WHERE workspace_id = $1 AND id = $2",
        )
        .bind(&fx.workspace)
        .bind(&pub_c_id)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
    };
    assert_eq!(row().await.0, "on_request");
    // Someone else confirmed the last disclosure, so the row must change with this one.
    sqlx::query(
        "UPDATE trust_center_documents SET disclosure_confirmed_by_member_id = 'priya'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, opened) = open_to_all(true, updated_at).await;
    assert_eq!(status, StatusCode::OK, "{opened}");
    assert_eq!(row().await, ("public".into(), Some("omar".into())));
    let acknowledged: (Vec<String>, Option<String>, Option<String>) = sqlx::query_as(
        "SELECT trust_center_changed_fields, disclosure_confirmed_by_member_id,
                disclosure_document_classification
         FROM access_events
         WHERE workspace_id = $1 AND trust_center_document_id = $2
           AND trust_center_changed_fields = ARRAY['access']",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(
        acknowledged,
        (
            vec!["access".into()],
            Some("omar".into()),
            Some("restricted".into())
        )
    );

    // A document that proves a framework shown as compliant is withdrawn only with a decision on
    // what visitors read from then on.
    sqlx::query(
        "WITH pack AS (
             INSERT INTO framework_packs (workspace_id, origin, framework, edition, name, source_note,
                 licence_note, content_digest, recorded_by_member_id, request_id)
             VALUES ($1, 'custom', 'proven', '1', 'Proven framework', 'Northwind import',
                 'Internal use', repeat('b', 64), 'priya', 'proven') RETURNING id
         ), active AS (
             INSERT INTO framework_pack_activations
                 (workspace_id, pack_id, active, recorded_by_member_id, request_id)
             SELECT $1, id, true, 'priya', 'proven' FROM pack
         )
         INSERT INTO trust_center_frameworks
             (workspace_id, pack_id, status, certificate_publication_id)
         SELECT $1, id, 'compliant', $2 FROM pack",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let withdraw = async |decision: Option<&str>| {
        let mut body = json!({ "workspaceId": fx.workspace, "memberId": "priya" });
        if let Some(decision) = decision {
            body["frameworkStatus"] = json!(decision);
        }
        let path = format!("/api/trust-center/documents/{pub_c_id}/withdraw");
        call_json(&fx.app, Method::POST, &path, Some(&fx.operator), Some(body)).await
    };
    let shown = async || {
        sqlx::query_as::<_, (bool, Option<String>)>(
            "SELECT t.withdrawn_at IS NOT NULL, f.status
             FROM trust_center_frameworks f
             JOIN trust_center_documents t
               ON (t.workspace_id, t.id) = (f.workspace_id, f.certificate_publication_id)
             WHERE f.workspace_id = $1",
        )
        .bind(&fx.workspace)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
    };
    let (status, refused) = withdraw(None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "framework_status_undecided");
    assert_eq!(shown().await, (false, Some("compliant".into())));

    // A proof past its last valid day takes "Compliant" off the public page and gives it back once
    // renewed. Program management is told once for each day, also when the sweep runs again.
    sqlx::query(
        "INSERT INTO trust_center_settings
             (workspace_id, title, updated_by_member_id, frameworks_enabled, public_visible)
         VALUES ($1, 'Northwind', 'priya', true, true)
         ON CONFLICT (workspace_id) DO UPDATE SET frameworks_enabled = true, public_visible = true",
    )
    .bind(&fx.workspace)
    .execute(&fx.pool)
    .await
    .unwrap();
    let today = chrono::Utc::now().date_naive();
    let mut told = Vec::new();
    for (days, expired, status, kind) in [
        (-1, true, Value::Null, "trust_center_proof_expired"),
        (0, false, json!("compliant"), "trust_center_proof_expiring"),
    ] {
        let (answer, updated) = call_json(
            &fx.app,
            Method::PUT,
            &format!("/api/trust-center/documents/{pub_c_id}"),
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace, "memberId": "priya",
                "validUntil": today + chrono::Duration::days(days)
            })),
        )
        .await;
        assert_eq!(answer, StatusCode::OK, "{updated}");
        assert_eq!(updated["document"]["expired"], expired, "{updated}");
        let path = format!("/api/public/trust-center/{}", fx.workspace);
        let (_, page) = call_json(&fx.app, Method::GET, &path, None, None).await;
        assert_eq!(page["frameworks"][0]["name"], "Proven framework", "{page}");
        assert_eq!(
            page["updatedAt"], updated["document"]["updatedAt"],
            "{page}"
        );
        assert_eq!(page["frameworks"][0]["status"], status, "{page}");
        assert_eq!(page["frameworks"][0]["certificate"].is_null(), expired);
        told.push(kind.to_owned());
        // A proof past its day can't leave "Compliant" behind when it is withdrawn or taken off the
        // framework, and nobody is told about a word that is on no page.
        if expired {
            let (answer, refused) = withdraw(Some("keep")).await;
            assert_eq!(answer, StatusCode::CONFLICT, "{refused}");
            let pack: String = sqlx::query_scalar(
                "SELECT pack_id::text FROM trust_center_frameworks WHERE workspace_id = $1",
            )
            .bind(&fx.workspace)
            .fetch_one(&fx.pool)
            .await
            .unwrap();
            let (answer, refused) = call_json(
                &fx.app,
                Method::PUT,
                "/api/trust-center/settings",
                Some(&fx.operator),
                Some(json!({
                    "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
                    "expectedUpdatedAt": settings_version(&fx.app, &fx.operator).await,
                    "frameworks": [{ "packId": pack, "status": "compliant" }]
                })),
            )
            .await;
            assert_eq!(answer, StatusCode::CONFLICT, "{refused}");
            assert_eq!(refused["error"], "framework_status_undecided");
        }
        for listed in [false, true, true] {
            sqlx::query(
                "UPDATE trust_center_settings SET frameworks_enabled = $2 WHERE workspace_id = $1",
            )
            .bind(&fx.workspace)
            .bind(listed)
            .execute(&fx.pool)
            .await
            .unwrap();
            super::proof_expiry::sweep(&fx.pool, Some(&fx.workspace))
                .await
                .unwrap();
            let events: Vec<String> = sqlx::query_scalar(
                "SELECT event_kind FROM notification_events
                 WHERE workspace_id = $1 AND event_kind LIKE 'trust_center_proof_%' ORDER BY id",
            )
            .bind(&fx.workspace)
            .fetch_all(&fx.pool)
            .await
            .unwrap();
            assert_eq!(events, told[..told.len() - usize::from(!listed)]);
        }
    }
    // Past its day, the answer covers every part of a shipped framework, also a part without a document.
    sqlx::query(
        "WITH part (framework, status, proof) AS (
             VALUES ('aicpa-soc2-security', 'compliant', $2),
                 ('aicpa-soc2-availability', 'compliant', NULL),
                 ('aicpa-soc2-privacy', 'in_progress', NULL)
         ), pack AS (
             INSERT INTO framework_packs (workspace_id, origin, framework, edition, name, source_note,
                 licence_note, content_digest, recorded_by_member_id, request_id)
             SELECT $1, 'shipped', framework, '1', framework, 'Northwind', 'Internal use',
                 repeat('c', 64), 'priya', framework FROM part RETURNING id, framework
         ), active AS (
             INSERT INTO framework_pack_activations
                 (workspace_id, pack_id, active, recorded_by_member_id, request_id)
             SELECT $1, id, true, 'priya', framework FROM pack
         ), ended AS (
             UPDATE trust_center_documents SET valid_until = current_date - 3
             WHERE workspace_id = $1 AND id = $2
         )
         INSERT INTO trust_center_frameworks
             (workspace_id, pack_id, status, certificate_publication_id)
         SELECT $1, pack.id, part.status, part.proof FROM pack JOIN part USING (framework)",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    // The settings can't bring the word back by leaving out the part whose proof ended. Named without a
    // status, that proof still takes the word off the page. The last save puts the parts back.
    let part = async |framework: &str| -> String {
        sqlx::query_scalar(
            "SELECT id::text FROM framework_packs WHERE workspace_id = $1 AND framework = $2",
        )
        .bind(&fx.workspace)
        .bind(framework)
        .fetch_one(&fx.pool)
        .await
        .unwrap()
    };
    let before: Value = sqlx::query_scalar(
        "SELECT json_agg(json_build_object('packId', pack_id::text, 'status', status,
             'certificateId', certificate_publication_id))
         FROM trust_center_frameworks WHERE workspace_id = $1",
    )
    .bind(&fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    let other = json!({ "packId": part("aicpa-soc2-availability").await, "status": "compliant" });
    let silent = json!({ "packId": part("aicpa-soc2-security").await, "certificateId": pub_c_id });
    for (frameworks, expected) in [
        (json!([other]), StatusCode::CONFLICT),
        (json!([other, silent]), StatusCode::OK),
        (before, StatusCode::OK),
    ] {
        let (status, answer) = call_json(
            &fx.app,
            Method::PUT,
            "/api/trust-center/settings",
            Some(&fx.operator),
            Some(json!({
                "workspaceId": fx.workspace, "memberId": "priya", "subprocessorsEnabled": false,
                "frameworksEnabled": true, "publicVisible": true,
                "expectedUpdatedAt": settings_version(&fx.app, &fx.operator).await,
                "frameworks": frameworks
            })),
        )
        .await;
        assert_eq!(status, expected, "{answer}");
        if expected == StatusCode::CONFLICT {
            assert_eq!(answer["error"], "framework_status_undecided");
            continue;
        }
        let path = format!("/api/public/trust-center/{}", fx.workspace);
        let (status, page) = call_json(&fx.app, Method::GET, &path, None, None).await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let listed = page["frameworks"].as_array().unwrap();
        assert!(
            listed.iter().any(|entry| entry["name"] == "SOC 2")
                && listed.iter().all(|entry| entry["status"] != "compliant"),
            "{page}"
        );
        assert_eq!(withdraw(None).await.0, StatusCode::CONFLICT);
    }
    let (status, withdrawn) = withdraw(Some("unset")).await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(shown().await, (true, None));
    let left: (i64, i64) = sqlx::query_as(
        "SELECT count(*), count(status) FROM trust_center_frameworks WHERE workspace_id = $1",
    )
    .bind(&fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(left, (2, 0));
    let path = "/api/workspace/activity?kind=trust_center_document_withdrawn";
    let (_, activity) = call_json(&fx.app, Method::GET, path, Some(&fx.operator), None).await;
    assert_eq!(
        activity["events"][0]["trustCenterUnprovenStatus"], "unset",
        "{activity}"
    );

    // Before its last day too, the answer covers a part that is compliant without a document, also one
    // that is switched off now and may come back.
    sqlx::query(
        "WITH renewed AS (
             UPDATE trust_center_documents
             SET withdrawn_at = NULL, withdrawn_by_member_id = NULL, valid_until = NULL
             WHERE workspace_id = $1 AND id = $2
         ), dormant AS (
             INSERT INTO framework_pack_activations
                 (workspace_id, pack_id, active, recorded_by_member_id, request_id)
             SELECT $1, id, false, 'priya', 'off-privacy' FROM framework_packs
             WHERE workspace_id = $1 AND framework = 'aicpa-soc2-privacy'
         )
         INSERT INTO trust_center_frameworks
             (workspace_id, pack_id, status, certificate_publication_id)
         SELECT $1, id, 'compliant', CASE framework WHEN 'aicpa-soc2-security' THEN $2 END
         FROM framework_packs
         WHERE workspace_id = $1 AND framework LIKE 'aicpa-soc2-%'
         ON CONFLICT (workspace_id, pack_id) DO UPDATE SET status = 'compliant'",
    )
    .bind(&fx.workspace)
    .bind(&pub_c_id)
    .execute(&fx.pool)
    .await
    .unwrap();
    let (status, withdrawn) = withdraw(Some("unset")).await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    let path = format!("/api/public/trust-center/{}", fx.workspace);
    let (_, page) = call_json(&fx.app, Method::GET, &path, None, None).await;
    assert!(
        page["frameworks"]
            .as_array()
            .unwrap()
            .iter()
            .all(|entry| entry["status"].is_null()),
        "{page}"
    );
    let left: i64 = sqlx::query_scalar(
        "SELECT count(status) FROM trust_center_frameworks WHERE workspace_id = $1",
    )
    .bind(&fx.workspace)
    .fetch_one(&fx.pool)
    .await
    .unwrap();
    assert_eq!(left, 0);

    // A deactivated framework asks nothing, and doesn't come back as compliant without its proof.
    for statement in [
        "UPDATE trust_center_documents
         SET withdrawn_at = NULL, withdrawn_by_member_id = NULL WHERE workspace_id = $1",
        "UPDATE trust_center_frameworks SET status = 'compliant' WHERE workspace_id = $1",
        "INSERT INTO framework_pack_activations
             (workspace_id, pack_id, active, recorded_by_member_id, request_id)
         SELECT $1, id, false, 'priya', 'dormant-' || id FROM framework_packs WHERE workspace_id = $1",
    ] {
        sqlx::query(statement)
            .bind(&fx.workspace)
            .execute(&fx.pool)
            .await
            .unwrap();
    }
    let (status, withdrawn) = withdraw(None).await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(shown().await, (true, None));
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
            "expectedUpdatedAt": pub_a1["document"]["publishedAt"],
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
            "expectedUpdatedAt": pub_a1["document"]["publishedAt"],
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
                "expectedUpdatedAt": pub_a1["document"]["publishedAt"],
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
