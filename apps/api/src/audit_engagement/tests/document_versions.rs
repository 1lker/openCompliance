use std::{fs, os::unix::fs::PermissionsExt};

use axum::http::Method;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;
use crate::evidence_store::EvidenceStore;

const FIRST: &[u8] = b"%PDF-1.7 synthetic access review, version one";
const SECOND: &[u8] = b"%PDF-1.7 synthetic access review, version two";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

async fn request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    content_type: Option<&str>,
    body: Vec<u8>,
) -> (StatusCode, Vec<u8>) {
    let mut builder = Request::builder()
        .method(method)
        .uri(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie);
    if let Some(content_type) = content_type {
        builder = builder.header(header::CONTENT_TYPE, content_type);
    }
    let response = app
        .clone()
        .oneshot(builder.body(Body::from(body)).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 16 * 1024 * 1024)
        .await
        .unwrap();
    (status, bytes.to_vec())
}

async fn json_request(
    app: &Router,
    method: Method,
    path: &str,
    cookie: &str,
    body: Option<Value>,
) -> (StatusCode, Value) {
    let (status, bytes) = request(
        app,
        method,
        path,
        cookie,
        body.as_ref().map(|_| "application/json"),
        body.map_or_else(Vec::new, |value| value.to_string().into_bytes()),
    )
    .await;
    (status, serde_json::from_slice(&bytes).unwrap())
}

struct Fixture {
    _root: TempDir,
    app: Router,
    workspace: String,
    operator: String,
    auditor: String,
    outsider: String,
    participant: String,
    tester: String,
    foreign: String,
    control: String,
    foreign_control: String,
    document: String,
    pin: String,
    engagement: String,
}

impl Fixture {
    fn download(&self, version: i32) -> String {
        format!(
            "{ENGAGEMENTS}/{}/documents/{}/versions/{version}/download",
            self.engagement, self.document
        )
    }

    fn withdraw(&self, version: i32) -> String {
        format!(
            "{ENGAGEMENTS}/{}/documents/{}/versions/{version}/withdraw",
            self.engagement, self.document
        )
    }

    fn pins(&self, control: &str) -> String {
        format!("/api/controls/{control}/document-pins")
    }

    fn actor(&self, member: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member})
    }
}

/// A control pinned to version 1 of a document, an engagement that selected that pin, and then
/// version 2 uploaded.
async fn fixture() -> Fixture {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    sqlx::migrate!().run(&pool).await.unwrap();
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&app, &pool, &workspace, "operator", Role::Operator, None).await;
    let auditor = sign_in(&app, &pool, &workspace, "auditor", Role::Reviewer, None).await;
    let outsider = sign_in(&app, &pool, &workspace, "outsider", Role::Reviewer, None).await;
    let participant = sign_in(
        &app,
        &pool,
        &workspace,
        "participant",
        Role::Participant,
        None,
    )
    .await;
    let tester = sign_in(&app, &pool, &workspace, "tester", Role::Tester, None).await;
    let foreign = sign_in(
        &app,
        &pool,
        &other_workspace,
        "operator",
        Role::Operator,
        None,
    )
    .await;
    let definition = |workspace: &str| {
        json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"control",
            "title":"Access review", "scope":"Production", "objective":"Review access quarterly.",
            "ownerMemberId":"operator", "applicability":"applicable", "nextReviewOn":"2027-01-01",
        })
    };
    let (status, created) = call(
        &app,
        "/api/controls",
        &operator,
        Some(definition(&workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let control = created["control"]["id"].as_str().unwrap().to_owned();
    let (status, created) = call(
        &app,
        "/api/controls",
        &foreign,
        Some(definition(&other_workspace)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let foreign_control = created["control"]["id"].as_str().unwrap().to_owned();

    let (status, uploaded) = request(
        &app,
        Method::POST,
        &format!(
            "/api/documents?workspaceId={workspace}&memberId=operator&requestId=v1&title=Access%20review\
             &classification=confidential&ownerMemberId=operator&fileName=access%20review.pdf&sha256={}",
            digest(FIRST)
        ),
        &operator,
        Some("application/pdf"),
        FIRST.to_vec(),
    )
    .await;
    let uploaded: Value = serde_json::from_slice(&uploaded).unwrap();
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let document = uploaded["document"]["id"].as_str().unwrap().to_owned();

    let pin_input = json!({
        "workspaceId":workspace, "memberId":"operator", "requestId":"pin-1", "expectedRevision":1,
        "documentId":document, "version":1, "evidenceOn":"2026-01-12",
    });
    let (status, pinned) = call(
        &app,
        &format!("/api/controls/{control}/document-pins"),
        &operator,
        Some(pin_input.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned}");
    assert_eq!(
        call(
            &app,
            &format!("/api/controls/{control}/document-pins"),
            &operator,
            Some(pin_input),
        )
        .await,
        (StatusCode::OK, pinned.clone())
    );
    let pin = pinned["pin"]["id"].as_str().unwrap().to_owned();

    let (status, engagement) = call(
        &app,
        ENGAGEMENTS,
        &operator,
        Some(json!({
            "workspaceId":workspace, "memberId":"operator", "requestId":"documents",
            "title":"Access review sample", "periodFrom":"2026-01-10", "periodUntil":"2026-01-20",
            "reviewerMemberId":"auditor", "selections":[],
            "documentVersionSelections":[{"controlId":control,"pinId":pin}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement = engagement["id"].as_str().unwrap().to_owned();

    let (status, uploaded) = request(
        &app,
        Method::POST,
        &format!(
            "/api/documents/{document}/versions?workspaceId={workspace}&memberId=operator&requestId=v2\
             &fileName=access%20review%20v2.pdf&sha256={}",
            digest(SECOND)
        ),
        &operator,
        Some("application/pdf"),
        SECOND.to_vec(),
    )
    .await;
    assert_eq!(
        status,
        StatusCode::CREATED,
        "{}",
        String::from_utf8_lossy(&uploaded)
    );
    Fixture {
        _root: root,
        app,
        workspace,
        operator,
        auditor,
        outsider,
        participant,
        tester,
        foreign,
        control,
        foreign_control,
        document,
        pin,
        engagement,
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn control_pin_keeps_version_one_and_notes_a_newer_version() {
    let f = fixture().await;
    let (status, page) = call(&f.app, &f.pins(&f.control), &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{page}");
    let pin = &page["pins"][0];
    assert_eq!(pin["id"], f.pin);
    assert_eq!(pin["version"], 1);
    assert_eq!(pin["digest"], digest(FIRST));
    assert_eq!(pin["evidenceOn"], "2026-01-12");
    assert_eq!(pin["latestVersion"], 2);
    assert_eq!(pin["newerVersionExists"], true);

    let reused = json!({
        "workspaceId":f.workspace, "memberId":"operator", "requestId":"pin-1", "expectedRevision":1,
        "documentId":f.document, "version":2, "evidenceOn":"2026-01-12",
    });
    let (status, _) = call(&f.app, &f.pins(&f.control), &f.operator, Some(reused)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for (cookie, member) in [
        (&f.auditor, "auditor"),
        (&f.participant, "participant"),
        (&f.tester, "tester"),
    ] {
        assert_eq!(
            call(&f.app, &f.pins(&f.control), cookie, None).await,
            hidden
        );
        let attempt = json!({
            "workspaceId":f.workspace, "memberId":member, "requestId":"pin-refused", "expectedRevision":1,
            "documentId":f.document, "version":2, "evidenceOn":"2026-01-12",
        });
        assert_eq!(
            call(&f.app, &f.pins(&f.control), cookie, Some(attempt)).await,
            hidden
        );
    }
    assert_eq!(
        call(&f.app, &f.pins(&f.control), &f.foreign, None).await,
        hidden
    );
    let foreign_pin = json!({
        "workspaceId":f.workspace, "memberId":"operator", "requestId":"pin-foreign", "expectedRevision":1,
        "documentId":f.document, "version":1, "evidenceOn":"2026-01-12",
    });
    assert_eq!(
        call(
            &f.app,
            &f.pins(&f.foreign_control),
            &f.operator,
            Some(foreign_pin)
        )
        .await,
        hidden
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_downloads_selected_version_matching_frozen_digest() {
    let f = fixture().await;
    let (status, detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{}", f.engagement),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let selected = &detail["documentVersions"][0];
    assert_eq!(selected["version"], 1);
    assert_eq!(selected["digest"], digest(FIRST));
    assert_eq!(selected["evidenceOn"], "2026-01-12");
    assert!(selected["uploadedAt"].is_string());
    assert!(selected["withdrawnAt"].is_null());
    let (status, bytes) = request(
        &f.app,
        Method::GET,
        &f.download(1),
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, FIRST);
    assert_eq!(digest(&bytes), selected["digest"]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn withdrawn_access_denies_download_and_lists_who_and_when() {
    let f = fixture().await;
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.auditor, Some(f.actor("auditor"))).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(1),
            &f.outsider,
            Some(f.actor("outsider"))
        )
        .await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(1),
            &f.participant,
            Some(f.actor("participant"))
        )
        .await,
        hidden
    );
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.tester, Some(f.actor("tester"))).await,
        hidden
    );
    let foreign_actor = json!({"workspaceId":f.workspace,"memberId":"operator"});
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.foreign, Some(foreign_actor)).await,
        hidden
    );
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(2),
            &f.operator,
            Some(f.actor("operator"))
        )
        .await,
        hidden
    );

    let (status, withdrawn) = call(
        &f.app,
        &f.withdraw(1),
        &f.operator,
        Some(f.actor("operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["selection"]["withdrawnByMemberId"], "operator");
    assert!(withdrawn["selection"]["withdrawnAt"].is_string());
    let (status, again) = call(
        &f.app,
        &f.withdraw(1),
        &f.operator,
        Some(f.actor("operator")),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(again["selection"], withdrawn["selection"]);

    let (status, _) = request(
        &f.app,
        Method::GET,
        &f.download(1),
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{}", f.engagement),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let listed = &detail["documentVersions"][0];
    assert_eq!(listed["withdrawnByMemberId"], "operator");
    assert_eq!(listed["withdrawnAt"], withdrawn["selection"]["withdrawnAt"]);
    assert_eq!(listed["digest"], digest(FIRST));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handoff_carries_selected_version_bytes_that_verify_offline() {
    let f = fixture().await;
    let (status, handoff) = json_request(
        &f.app,
        Method::POST,
        &format!("{ENGAGEMENTS}/{}/export", f.engagement),
        &f.auditor,
        Some(f.actor("auditor")),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    let documents = handoff["documentVersions"].as_array().unwrap();
    assert_eq!(documents.len(), 1);
    let content = STANDARD
        .decode(documents[0]["contentBase64"].as_str().unwrap())
        .unwrap();
    assert_eq!(content, FIRST);
    assert_eq!(digest(&content), documents[0]["digest"]);
    assert_eq!(documents[0]["version"], 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pinned_or_selected_version_is_kept_and_the_refusal_names_its_holders() {
    let f = fixture().await;
    let version = |number: i32| format!("/api/documents/{}/versions/{number}", f.document);
    let (status, held) = json_request(&f.app, Method::DELETE, &version(1), &f.operator, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{held}");
    assert_eq!(held["error"], "document_version_held");
    assert_eq!(
        held["holders"],
        json!([
            {"kind":"control","id":f.control,"title":"Access review"},
            {"kind":"audit_engagement","id":f.engagement,"title":"Access review sample"},
        ])
    );
    let (status, kept) = json_request(&f.app, Method::DELETE, &version(2), &f.operator, None).await;
    assert_eq!(status, StatusCode::CONFLICT, "{kept}");
    assert_eq!(kept["holders"], json!([]));
    for cookie in [&f.auditor, &f.participant, &f.tester] {
        let (status, _) = json_request(&f.app, Method::DELETE, &version(1), cookie, None).await;
        assert_eq!(status, StatusCode::FORBIDDEN);
    }
    let (status, _) = json_request(&f.app, Method::DELETE, &version(1), &f.foreign, None).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    let (status, bytes) = request(
        &f.app,
        Method::GET,
        &format!("/api/documents/{}/versions/1/download", f.document),
        &f.operator,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, FIRST);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn reviewer_cannot_read_a_version_that_was_not_selected() {
    let f = fixture().await;
    let (status, bytes) = request(
        &f.app,
        Method::GET,
        &f.download(2),
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_ne!(bytes, SECOND);
    let (status, _) = request(
        &f.app,
        Method::GET,
        &f.download(99),
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let (status, _) = request(
        &f.app,
        Method::GET,
        &format!("/api/documents/{}/versions/2/download", f.document),
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    for cookie in [&f.outsider, &f.participant, &f.tester, &f.foreign] {
        let (status, _) = request(
            &f.app,
            Method::GET,
            &f.download(1),
            cookie,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, StatusCode::NOT_FOUND);
    }
}
