use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt};

use axum::http::Method;
use base64::{Engine, engine::general_purpose::STANDARD};
use sha2::{Digest, Sha256};
use tempfile::TempDir;

use super::*;
use crate::{evidence_documents::settings::DocumentLimits, evidence_store::EvidenceStore};

const FIRST: &[u8] = b"%PDF-1.7 synthetic access review, version one";
const SECOND: &[u8] = b"%PDF-1.7 synthetic access review, version two";
const HANDBOOK: &[u8] = b"%PDF-1.7 synthetic access handbook";
const FOREIGN: &[u8] = b"%PDF-1.7 synthetic review of another workspace";
const LATE: &[u8] = b"%PDF-1.7 synthetic review dated after the period";

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{}", hex_lower(Sha256::digest(bytes)))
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
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, bytes.to_vec())
}

/// Posts `body` as JSON to `path` and returns the status and the body as sent.
async fn post_bytes(app: &Router, path: &str, cookie: &str, body: &Value) -> (StatusCode, Vec<u8>) {
    request(
        app,
        Method::POST,
        path,
        cookie,
        Some("application/json"),
        body.to_string().into_bytes(),
    )
    .await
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
    if status == StatusCode::OK && path.ends_with("/export") {
        return (status, crate::handoff_package::test_support::unpack(&bytes));
    }
    (status, serde_json::from_slice(&bytes).unwrap())
}

struct Fixture {
    _root: TempDir,
    app: Router,
    pool: PgPool,
    workspace: String,
    other_workspace: String,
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

    /// Uploads a new document, pins version 1 to the control and returns its document and pin IDs.
    async fn pinned_document(&self, name: &str, bytes: &[u8]) -> (String, String) {
        self.pinned_document_on(name, bytes, "2026-01-12").await
    }

    /// [`Self::pinned_document`] with the evidence dated `evidence_on`.
    async fn pinned_document_on(
        &self,
        name: &str,
        bytes: &[u8],
        evidence_on: &str,
    ) -> (String, String) {
        let (status, uploaded) = request(
            &self.app,
            Method::POST,
            &format!(
                "/api/documents?workspaceId={}&memberId=operator&requestId=upload-{name}&title={name}\
                 &classification=confidential&ownerMemberId=operator&fileName={name}.pdf&sha256={}",
                self.workspace,
                digest(bytes)
            ),
            &self.operator,
            Some("application/pdf"),
            bytes.to_vec(),
        )
        .await;
        let uploaded: Value = serde_json::from_slice(&uploaded).unwrap();
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let document = uploaded["document"]["id"].as_str().unwrap().to_owned();
        let (status, pinned) = call(
            &self.app,
            &self.pins(&self.control),
            &self.operator,
            Some(json!({
                "workspaceId":self.workspace, "memberId":"operator", "requestId":format!("pin-{name}"),
                "expectedRevision":1, "documentId":document, "version":1, "evidenceOn":evidence_on,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{pinned}");
        (document, pinned["pin"]["id"].as_str().unwrap().to_owned())
    }

    /// Uploads a document in the other workspace and pins it to that workspace's control, dated
    /// inside the engagement's period. Returns the pin ID.
    async fn foreign_pin(&self) -> String {
        let (status, uploaded) = request(
            &self.app,
            Method::POST,
            &format!(
                "/api/documents?workspaceId={}&memberId=operator&requestId=upload-foreign&title=Foreign\
                 &classification=confidential&ownerMemberId=operator&fileName=foreign.pdf&sha256={}",
                self.other_workspace,
                digest(FOREIGN)
            ),
            &self.foreign,
            Some("application/pdf"),
            FOREIGN.to_vec(),
        )
        .await;
        let uploaded: Value = serde_json::from_slice(&uploaded).unwrap();
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let (status, pinned) = call(
            &self.app,
            &self.pins(&self.foreign_control),
            &self.foreign,
            Some(json!({
                "workspaceId":self.other_workspace, "memberId":"operator", "requestId":"pin-foreign",
                "expectedRevision":1, "documentId":uploaded["document"]["id"], "version":1,
                "evidenceOn":"2026-01-12",
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{pinned}");
        pinned["pin"]["id"].as_str().unwrap().to_owned()
    }

    async fn engagement_selecting(&self, name: &str, pins: &[&str]) -> String {
        let selections: Vec<Value> = pins
            .iter()
            .map(|pin| json!({"controlId":self.control,"pinId":pin}))
            .collect();
        let (status, engagement) = call(
            &self.app,
            ENGAGEMENTS,
            &self.operator,
            Some(json!({
                "workspaceId":self.workspace, "memberId":"operator", "requestId":name,
                "title":name, "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
                "reviewerMemberId":"auditor", "selections":[], "documentVersionSelections":selections,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{engagement}");
        release(&self.app, &self.operator, &engagement).await;
        engagement["id"].as_str().unwrap().to_owned()
    }

    async fn export(&self, engagement: &str) -> (StatusCode, Value) {
        json_request(
            &self.app,
            Method::POST,
            &format!("{ENGAGEMENTS}/{engagement}/export"),
            &self.auditor,
            Some(self.actor("auditor")),
        )
        .await
    }

    /// Engagement-scoped document downloads recorded for the reviewer, oldest first.
    async fn engagement_downloads(&self, engagement: &str) -> Vec<(i64, i32)> {
        sqlx::query_as(
            "SELECT document_id, document_version FROM access_events
             WHERE workspace_id = $1 AND member_id = 'auditor' AND kind = 'document_downloaded'
               AND audit_engagement_id = $2
             ORDER BY id",
        )
        .bind(&self.workspace)
        .bind(engagement)
        .fetch_all(&self.pool)
        .await
        .unwrap()
    }
}

/// Decodes every shipped version and checks it against its frozen digest, as an offline verifier does.
fn verify_offline(handoff: &Value) -> Vec<(String, Option<Vec<u8>>)> {
    handoff["documentVersions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            let content = item["contentBase64"]
                .as_str()
                .map(|encoded| STANDARD.decode(encoded).unwrap());
            if let Some(content) = &content {
                assert_eq!(digest(content), item["digest"]);
                assert_eq!(content.len() as u64, item["sizeBytes"].as_u64().unwrap());
            }
            (item["documentId"].as_str().unwrap().to_owned(), content)
        })
        .collect()
}

/// A control pinned to version 1 of a document, an engagement that selected that pin, and then
/// version 2 uploaded.
async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let app = crate::handoff_package::signed_app(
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
            "title":"Access review sample", "periodFrom":"2026-01-10", "accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-01-20",
            "reviewerMemberId":"auditor", "selections":[],
            "documentVersionSelections":[{"controlId":control,"pinId":pin}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    release(&app, &operator, &engagement).await;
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
        pool,
        workspace,
        other_workspace,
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
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (cookie, member) in [
        (&f.auditor, "auditor"),
        (&f.participant, "participant"),
        (&f.tester, "tester"),
    ] {
        assert_eq!(
            call(&f.app, &f.pins(&f.control), cookie, None).await,
            wrong_role
        );
        let attempt = json!({
            "workspaceId":f.workspace, "memberId":member, "requestId":"pin-refused", "expectedRevision":1,
            "documentId":f.document, "version":2, "evidenceOn":"2026-01-12",
        });
        assert_eq!(
            call(&f.app, &f.pins(&f.control), cookie, Some(attempt)).await,
            wrong_role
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
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.auditor, Some(f.actor("auditor"))).await,
        wrong_role
    );
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(1),
            &f.outsider,
            Some(f.actor("outsider"))
        )
        .await,
        wrong_role
    );
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(1),
            &f.participant,
            Some(f.actor("participant"))
        )
        .await,
        wrong_role
    );
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.tester, Some(f.actor("tester"))).await,
        wrong_role
    );
    let foreign_actor = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "reason": "Out of scope"
    });
    assert_eq!(
        call(&f.app, &f.withdraw(1), &f.foreign, Some(foreign_actor)).await,
        hidden
    );
    let operator_withdraw = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "reason": "Superseded before handoff"
    });
    assert_eq!(
        call(
            &f.app,
            &f.withdraw(2),
            &f.operator,
            Some(operator_withdraw.clone())
        )
        .await,
        hidden
    );

    let (status, withdrawn) = call(
        &f.app,
        &f.withdraw(1),
        &f.operator,
        Some(operator_withdraw.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{withdrawn}");
    assert_eq!(withdrawn["selection"]["withdrawnByMemberId"], "operator");
    assert!(withdrawn["selection"]["withdrawnAt"].is_string());
    let (status, again) = call(&f.app, &f.withdraw(1), &f.operator, Some(operator_withdraw)).await;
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
    assert_eq!(listed["documentTitle"], "Withdrawn document");
    assert_eq!(listed["fileName"], "");
    assert_eq!(listed["sizeBytes"], 0);
    assert!(listed["digest"].is_null(), "{listed}");
    assert!(listed["withdrawnBy"]["active"].is_null(), "{listed}");

    let (status, op_detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{}", f.engagement),
        &f.operator,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{op_detail}");
    let op_listed = &op_detail["documentVersions"][0];
    assert_eq!(op_listed["digest"], digest(FIRST));
    assert_eq!(op_listed["withdrawnBy"]["id"], "operator");
    assert_eq!(op_listed["withdrawnBy"]["active"], true);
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
    let document: i64 = f.document.parse().unwrap();
    assert_eq!(f.engagement_downloads(&f.engagement).await, [(document, 1)]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn handoff_ships_documents_at_the_upload_limit_and_verifies_offline() {
    let f = fixture().await;
    let at_limit = |fill: u8| {
        let mut bytes = b"%PDF-1.7 ".to_vec();
        bytes.resize(DocumentLimits::default().max_bytes(), fill);
        bytes
    };
    let first = at_limit(b'a');
    let second_bytes = at_limit(b'b');
    let (first_document, first_pin) = f.pinned_document("signed-policy", &first).await;
    let (second_document, second_pin) = f.pinned_document("risk-register", &second_bytes).await;

    let single = f.engagement_selecting("single", &[&first_pin]).await;
    let (status, handoff) = f.export(&single).await;
    assert_eq!(status, StatusCode::OK, "{}", handoff["error"]);
    assert_eq!(
        verify_offline(&handoff),
        [(first_document.clone(), Some(first.clone()))]
    );

    let both = f
        .engagement_selecting("both", &[&first_pin, &second_pin])
        .await;
    let (status, handoff) = f.export(&both).await;
    assert_eq!(status, StatusCode::OK, "{}", handoff["error"]);
    assert_eq!(
        verify_offline(&handoff),
        [
            (first_document.clone(), Some(first)),
            (second_document.clone(), Some(second_bytes.clone())),
        ]
    );
    let downloads = |documents: &[&str]| -> Vec<(i64, i32)> {
        documents
            .iter()
            .map(|id| (id.parse().unwrap(), 1))
            .collect()
    };
    assert_eq!(
        f.engagement_downloads(&both).await,
        downloads(&[&first_document, &second_document])
    );

    let withdraw = format!("{ENGAGEMENTS}/{both}/documents/{first_document}/versions/1/withdraw");
    let (status, _) = call(
        &f.app,
        &withdraw,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "reason": "Withdrawn from sample"
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, handoff) = f.export(&both).await;
    assert_eq!(status, StatusCode::OK, "{}", handoff["error"]);
    assert_eq!(
        verify_offline(&handoff),
        [
            (first_document.clone(), None),
            (second_document.clone(), Some(second_bytes)),
        ]
    );
    assert_eq!(
        f.engagement_downloads(&both).await,
        downloads(&[&first_document, &second_document, &second_document])
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn selection_stays_on_the_version_and_digest_of_its_pin() {
    let f = fixture().await;
    let document: i64 = f.document.parse().unwrap();
    let stored = |version: i32| {
        sqlx::query_scalar::<_, String>(
            "SELECT content_digest FROM evidence_document_versions
             WHERE workspace_id = $1 AND document_id = $2 AND version = $3",
        )
        .bind(&f.workspace)
        .bind(document)
        .bind(version)
        .fetch_one(&f.pool)
    };
    let (first, second) = (stored(1).await.unwrap(), stored(2).await.unwrap());
    let refused = |result: Result<sqlx::postgres::PgQueryResult, sqlx::Error>| match result {
        Err(sqlx::Error::Database(error)) => error.is_foreign_key_violation(),
        _ => false,
    };
    let retarget = |version: i32, digest: String| {
        sqlx::query(
            "UPDATE audit_engagement_document_versions SET document_version = $3, content_digest = $4
             WHERE workspace_id = $1 AND engagement_id = $2",
        )
        .bind(&f.workspace)
        .bind(&f.engagement)
        .bind(version)
        .bind(digest)
        .execute(&f.pool)
    };
    // Another existing version with its own digest still is not what the pin froze.
    assert!(refused(retarget(2, second.clone()).await));
    // The pinned version under another version's digest matches neither the pin nor the version.
    assert!(refused(retarget(1, second.clone()).await));
    let pin_with = |digest: String, request: &'static str| {
        sqlx::query(
            "INSERT INTO control_document_pins (workspace_id, control_id, control_revision, document_id,
                 document_version, content_digest, evidence_on, pinned_by_member_id, request_id)
             VALUES ($1, $2, 1, $3, 1, $4, '2026-01-12', 'operator', $5)",
        )
        .bind(&f.workspace)
        .bind(f.control.parse::<i64>().unwrap())
        .bind(document)
        .bind(digest)
        .bind(request)
        .execute(&f.pool)
    };
    assert!(refused(pin_with(second.clone(), "other-digest").await));
    let rewrite = sqlx::query(
        "UPDATE control_document_pins SET document_version = 2, content_digest = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&f.workspace)
    .bind(f.pin.parse::<i64>().unwrap())
    .bind(&second)
    .execute(&f.pool)
    .await;
    assert!(refused(rewrite));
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
    assert_eq!(digest(&bytes), format!("sha256:{first}"));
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
    for (cookie, refused) in [
        (&f.outsider, StatusCode::NOT_FOUND),
        (&f.participant, StatusCode::FORBIDDEN),
        (&f.tester, StatusCode::FORBIDDEN),
        (&f.foreign, StatusCode::NOT_FOUND),
    ] {
        let (status, _) = request(
            &f.app,
            Method::GET,
            &f.download(1),
            cookie,
            None,
            Vec::new(),
        )
        .await;
        assert_eq!(status, refused);
    }
}

/// A policy with one published revision in force from `effective_from`.
async fn policy_in_force(f: &Fixture, request: &str, effective_from: &str) -> String {
    policy_in(&f.pool, &f.workspace, request, effective_from).await
}

/// A policy of `workspace` with one published revision in force from `effective_from`.
async fn policy_in(pool: &PgPool, workspace: &str, request: &str, effective_from: &str) -> String {
    let id = sqlx::query_scalar::<_, i64>(
        "INSERT INTO program_policies (workspace_id, created_by_member_id, request_id, owner_member_id)
         VALUES ($1, 'operator', $2, 'operator') RETURNING id",
    )
    .bind(workspace)
    .bind(request)
    .fetch_one(pool)
    .await
    .unwrap();
    for statement in [
        "INSERT INTO program_policy_revisions (workspace_id, policy_id, revision, title, content, created_by_member_id, request_id)
         VALUES ($1, $2, 1, 'Access control', 'Revision 1', 'operator', NULL)",
        "INSERT INTO program_policy_reviews (workspace_id, policy_id, revision, decision, reason, reviewed_by_member_id, request_id)
         VALUES ($1, $2, 1, 'approved', 'Approved', 'operator', 'review-1')",
    ] {
        sqlx::query(statement)
            .bind(workspace)
            .bind(id)
            .execute(pool)
            .await
            .unwrap();
    }
    sqlx::query(
        "INSERT INTO program_policy_publications (workspace_id, policy_id, revision, published_by_member_id, request_id, effective_from)
         VALUES ($1, $2, 1, 'operator', 'publish-1', $3::date)",
    )
    .bind(workspace)
    .bind(id)
    .bind(effective_from)
    .execute(pool)
    .await
    .unwrap();
    id.to_string()
}

async fn assert_foreign_refused(
    f: &Fixture,
    path: &str,
    foreign: Value,
    absent_body: Value,
    replacements: &[(&str, &str)],
) {
    let mut named = f.actor("operator");
    named
        .as_object_mut()
        .unwrap()
        .extend(foreign.as_object().unwrap().clone());
    let mut unknown = f.actor("operator");
    unknown
        .as_object_mut()
        .unwrap()
        .extend(absent_body.as_object().unwrap().clone());
    let (status, body) = post_bytes(&f.app, path, &f.operator, &named).await;
    assert_eq!(status, StatusCode::CONFLICT, "{foreign}");
    let parsed: Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(parsed["error"], "selection_unavailable", "{parsed}");
    let (status, missing) = post_bytes(&f.app, path, &f.operator, &unknown).await;
    assert_eq!(status, StatusCode::CONFLICT, "{foreign}");
    let mut expected = String::from_utf8(missing).unwrap();
    for &(needle, replacement) in replacements {
        let from = format!("\"{needle}\"");
        let to = format!("\"{replacement}\"");
        expected = expected.replace(&from, &to);
    }
    assert_eq!(String::from_utf8(body).unwrap(), expected, "{foreign}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_operator_adds_a_policy_and_a_document_after_release_and_the_reviewer_reads_both_pinned()
{
    let f = fixture().await;
    let (handbook, handbook_pin) = f.pinned_document("handbook", HANDBOOK).await;
    let policy = policy_in_force(&f, "access-policy", "2026-01-01").await;
    let path = format!("{ENGAGEMENTS}/{}/evidence", f.engagement);
    let handbook_download = format!(
        "{ENGAGEMENTS}/{}/documents/{handbook}/versions/1/download",
        f.engagement
    );
    let add = |member: &str| {
        json!({
            "workspaceId":f.workspace, "memberId":member, "policyIds":[policy],
            "documentVersionSelections":[{"controlId":f.control,"pinId":handbook_pin}],
        })
    };
    // Before it is added, the reviewer cannot read the handbook.
    let (status, _) = request(
        &f.app,
        Method::GET,
        &handbook_download,
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);

    let (status, added) = call(&f.app, &path, &f.operator, Some(add("operator"))).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["id"], f.engagement);
    let (status, detail) = call(
        &f.app,
        &format!("{ENGAGEMENTS}/{}", f.engagement),
        &f.auditor,
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    assert_eq!(detail["policies"][0]["policyId"], policy);
    assert_eq!(detail["policies"][0]["revision"], 1);
    let documents = detail["documentVersions"].as_array().unwrap();
    assert_eq!(documents.len(), 2, "{detail}");
    let pinned = documents
        .iter()
        .find(|item| item["documentId"] == handbook)
        .unwrap();
    assert_eq!(pinned["version"], 1);
    assert_eq!(pinned["digest"], digest(HANDBOOK));
    let (status, bytes) = request(
        &f.app,
        Method::GET,
        &handbook_download,
        &f.auditor,
        None,
        Vec::new(),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(bytes, HANDBOOK);

    // The signed handoff carries both, and the shipped document verifies offline.
    let (status, handoff) = f.export(&f.engagement).await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    assert_eq!(handoff["policies"][0]["policyId"], policy);
    assert!(
        verify_offline(&handoff).iter().any(
            |(document, content)| *document == handbook && content.as_deref() == Some(HANDBOOK)
        )
    );

    // Adding what it already holds changes nothing and logs nothing more.
    let (status, again) = call(&f.app, &path, &f.operator, Some(add("operator"))).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND audit_engagement_id = $2 AND kind = 'audit_engagement_evidence_added'",
    )
    .bind(&f.workspace)
    .bind(&f.engagement)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);

    // A policy first in force after the period is refused with the record named.
    let later = policy_in_force(&f, "later-policy", "2026-03-01").await;
    let (status, refused) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({"workspaceId":f.workspace, "memberId":"operator", "policyIds":[later]})),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["refused"][0]["record"]["policyId"], later);
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    assert_eq!(
        call(&f.app, &path, &f.auditor, Some(add("auditor"))).await,
        wrong_role
    );
    let (status, _) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({"workspaceId":f.workspace, "memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // Another workspace's operator, signed in to their own workspace, reads exactly as if the
    // engagement did not exist.
    let foreign_add =
        json!({"workspaceId":f.other_workspace, "memberId":"operator", "policyIds":[policy]});
    let refused = post_bytes(&f.app, &path, &f.foreign, &foreign_add).await;
    let missing = post_bytes(
        &f.app,
        &format!("{ENGAGEMENTS}/{}/evidence", access::random_token().unwrap()),
        &f.foreign,
        &foreign_add,
    )
    .await;
    assert_eq!(refused.0, StatusCode::NOT_FOUND);
    assert_eq!(refused, missing);
    // Another workspace's evidence answers identically to records that do not exist.
    let foreign_policy =
        policy_in(&f.pool, &f.other_workspace, "foreign-policy", "2026-01-01").await;
    let foreign_pin = f.foreign_pin().await;
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, 'foreign-check', 'Foreign check', 'Fixture', 'manual/case', '2026-01-12T12:00:00Z', 'passed', 'Fixture')",
    )
    .bind(&f.other_workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let foreign_check = check_selection(&f.app, &f.foreign, "foreign-check").await;

    let foreign_tester = sign_in(
        &f.app,
        &f.pool,
        &f.other_workspace,
        "tester",
        Role::Tester,
        None,
    )
    .await;
    let (status, foreign_finding) = call(
        &f.app,
        FINDINGS,
        &f.foreign,
        Some(json!({
            "workspaceId": f.other_workspace,
            "memberId": "operator",
            "requestId": "foreign-finding",
            "title": "Foreign external assessment",
            "scope": "Fixture",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_finding}");
    let foreign_finding_id = foreign_finding["id"].as_str().unwrap().to_owned();
    let (status, foreign_report) = call(
        &f.app,
        &format!("{FINDINGS}/{foreign_finding_id}/reports"),
        &foreign_tester,
        Some(json!({
            "workspaceId": f.other_workspace,
            "memberId": "tester",
            "requestId": "foreign-report",
            "assessedOn": "2026-01-15",
            "outcome": "finding_confirmed",
            "documentReference": "foreign-report.pdf",
            "documentDigest": format!("sha256:{}", "e".repeat(64)),
            "summary": "Foreign report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{foreign_report}");
    let foreign_report_id = foreign_report["id"].as_str().unwrap().to_owned();

    let (status, manual) = call(
        &f.app,
        &format!("/api/controls/{}/manual-evidence", f.foreign_control),
        &f.foreign,
        Some(json!({
            "workspaceId": f.other_workspace,
            "memberId": "operator",
            "requestId": "foreign-manual",
            "expectedRevision": 1,
            "title": "Foreign custodian sign-off",
            "documentReference": "foreign-manual.pdf",
            "documentDigest": format!("sha256:{}", "f".repeat(64)),
            "evidenceOn": "2026-01-14",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual}");
    let foreign_manual_id = manual["evidence"]["id"].as_str().unwrap().to_owned();

    let foreign_control_id: i64 = f.foreign_control.parse().unwrap();
    let foreign_prowler_id: String = sqlx::query_scalar(
        "INSERT INTO control_prowler_evidence
            (workspace_id, control_id, control_revision, scanner_version, account_id,
             check_id, resource_id, observed_at, source_digest, reported_verdict,
             reported_coverage, submitted_by_member_id, request_id)
         VALUES ($1, $2, 1, '5.53.0', '111122223333',
                 's3_account_level_public_access_blocks',
                 'arn:aws:s3:us-east-1:111122223333:account', '2026-01-13T12:00:00Z'::timestamptz,
                 'sha256:' || repeat('9', 64), 'pass', 'partial', 'operator', 'foreign-prowler')
         RETURNING id::text",
    )
    .bind(&f.other_workspace)
    .bind(foreign_control_id)
    .fetch_one(&f.pool)
    .await
    .unwrap();

    let (status, saved) = call(
        &f.app,
        "/api/program/applicability-statements",
        &f.foreign,
        Some(json!({
            "workspaceId": f.other_workspace,
            "memberId": "operator",
            "requestId": "foreign-statement",
            "title": "Foreign Statement",
            "entries": [{"controlId": f.foreign_control, "controlRevision": 1}],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{saved}");
    let foreign_statement_id = saved["statement"]["id"].as_str().unwrap().to_owned();

    let absent = i64::MAX.to_string();
    assert_foreign_refused(
        &f,
        &path,
        json!({"policyIds": [foreign_policy]}),
        json!({"policyIds": [absent]}),
        &[(absent.as_str(), foreign_policy.as_str())],
    )
    .await;
    assert_foreign_refused(
        &f,
        &path,
        json!({
            "documentVersionSelections": [{
                "controlId": f.foreign_control,
                "pinId": foreign_pin,
            }],
        }),
        json!({
            "documentVersionSelections": [{
                "controlId": f.foreign_control,
                "pinId": absent,
            }],
        }),
        &[(absent.as_str(), foreign_pin.as_str())],
    )
    .await;
    assert_foreign_refused(
        &f,
        &path,
        json!({"selections": [foreign_check]}),
        json!({
            "selections": [{
                "kind": "check",
                "checkId": "absent-check",
                "evidenceRevisionDigest": foreign_check["evidenceRevisionDigest"],
            }],
        }),
        &[("absent-check", "foreign-check")],
    )
    .await;
    assert_foreign_refused(
        &f,
        &path,
        json!({
            "selections": [{
                "kind": "report",
                "findingId": foreign_finding_id,
                "reportId": foreign_report_id,
            }],
        }),
        json!({
            "selections": [{
                "kind": "report",
                "findingId": "absent-finding",
                "reportId": "absent-report",
            }],
        }),
        &[
            ("absent-finding", foreign_finding_id.as_str()),
            ("absent-report", foreign_report_id.as_str()),
        ],
    )
    .await;
    assert_foreign_refused(
        &f,
        &path,
        json!({
            "manualEvidenceSelections": [{
                "controlId": f.foreign_control,
                "manualEvidenceId": foreign_manual_id,
            }],
        }),
        json!({
            "manualEvidenceSelections": [{
                "controlId": f.foreign_control,
                "manualEvidenceId": absent,
            }],
        }),
        &[(absent.as_str(), foreign_manual_id.as_str())],
    )
    .await;
    assert_foreign_refused(
        &f,
        &path,
        json!({
            "prowlerEvidenceSelections": [{
                "controlId": f.foreign_control,
                "controlRevision": 1,
                "prowlerEvidenceId": foreign_prowler_id,
            }],
        }),
        json!({
            "prowlerEvidenceSelections": [{
                "controlId": f.foreign_control,
                "controlRevision": 1,
                "prowlerEvidenceId": absent,
            }],
        }),
        &[(absent.as_str(), foreign_prowler_id.as_str())],
    )
    .await;

    // Another workspace's applicability statement answers identically to one that does not exist.
    let mut foreign_stmt = f.actor("operator");
    foreign_stmt["applicabilityStatementId"] = json!(foreign_statement_id);
    let mut absent_stmt = f.actor("operator");
    absent_stmt["applicabilityStatementId"] = json!(absent);
    let foreign_stmt_res = post_bytes(&f.app, &path, &f.operator, &foreign_stmt).await;
    let absent_stmt_res = post_bytes(&f.app, &path, &f.operator, &absent_stmt).await;
    assert_eq!(foreign_stmt_res.0, StatusCode::NOT_FOUND);
    let parsed: Value = serde_json::from_slice(&foreign_stmt_res.1).unwrap();
    assert_eq!(parsed, json!({"error": "not_found"}));
    assert_eq!(foreign_stmt_res, absent_stmt_res);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adding_evidence_is_refused_whole_when_the_engagement_is_closed_full_or_an_item_is_out_of_period()
 {
    let f = fixture().await;
    let path = format!("{ENGAGEMENTS}/{}/evidence", f.engagement);
    let add = |extra: Value| {
        let mut body = f.actor("operator");
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        body
    };
    let held = |detail: &Value| {
        (
            detail["policies"].as_array().map_or(0, Vec::len),
            detail["documentVersions"].as_array().map_or(0, Vec::len),
        )
    };
    let detail_path = format!("{ENGAGEMENTS}/{}", f.engagement);
    let detail = || call(&f.app, &detail_path, &f.operator, None);
    let added_events = || {
        sqlx::query_scalar::<_, i64>(
            "SELECT count(*) FROM access_events
             WHERE workspace_id = $1 AND audit_engagement_id = $2 AND kind = 'audit_engagement_evidence_added'",
        )
        .bind(&f.workspace)
        .bind(&f.engagement)
        .fetch_one(&f.pool)
    };

    // A document dated after the period is refused, and with it the valid policy sent alongside.
    let (_, late_pin) = f.pinned_document_on("late", LATE, "2026-02-15").await;
    let policy = policy_in_force(&f, "in-force", "2026-01-01").await;
    let (status, refused) = call(
        &f.app,
        &path,
        &f.operator,
        Some(add(json!({"policyIds":[policy],
            "documentVersionSelections":[{"controlId":f.control,"pinId":late_pin}]}))),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "selection_unavailable");
    let refused = refused["refused"].as_array().unwrap();
    assert_eq!(refused.len(), 1, "{refused:?}");
    assert_eq!(refused[0]["record"]["pinId"], late_pin.as_str());
    assert_eq!(refused[0]["status"], "outside_period");
    let (status, before) = detail().await;
    assert_eq!(status, StatusCode::OK, "{before}");
    assert_eq!(held(&before), (0, 1), "{before}");
    assert_eq!(added_events().await.unwrap(), 0);

    // The engagement holds one document; it may hold up to the limit and no more.
    let mut policies = Vec::new();
    for index in 0..crate::audit_engagement::MAX_SELECTIONS {
        policies.push(policy_in_force(&f, &format!("limit-{index}"), "2026-01-01").await);
    }
    let last = policies.pop().unwrap();
    let (status, filled) = call(
        &f.app,
        &path,
        &f.operator,
        Some(add(json!({"policyIds":policies}))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{filled}");
    assert_eq!(
        call(
            &f.app,
            &path,
            &f.operator,
            Some(add(json!({"policyIds":[last]})))
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error":"audit_selection_limit"})
        )
    );
    let (_, full) = detail().await;
    assert_eq!(
        held(&full),
        (crate::audit_engagement::MAX_SELECTIONS - 1, 1),
        "{full}"
    );

    // A completed or revoked engagement takes nothing more.
    for (name, command, refusal) in [
        ("closing", "complete", "engagement_completed"),
        ("revoking", "revoke", "engagement_revoked"),
    ] {
        let engagement = f.engagement_selecting(name, &[&f.pin]).await;
        let (status, closed) = call(
            &f.app,
            &format!("{ENGAGEMENTS}/{engagement}/{command}"),
            &f.operator,
            Some(f.actor("operator")),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{closed}");
        assert_eq!(
            call(
                &f.app,
                &format!("{ENGAGEMENTS}/{engagement}/evidence"),
                &f.operator,
                Some(add(json!({"policyIds":[policy]}))),
            )
            .await,
            (StatusCode::CONFLICT, json!({"error":refusal})),
            "{command}"
        );
        let held_policies: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM audit_engagement_policies WHERE workspace_id = $1 AND engagement_id = $2",
        )
        .bind(&f.workspace)
        .bind(&engagement)
        .fetch_one(&f.pool)
        .await
        .unwrap();
        assert_eq!(held_policies, 0, "{command}");
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adding_evidence_supports_checks_reports_manual_prowler_and_applicability_statement() {
    let f = fixture().await;
    let path = format!("{ENGAGEMENTS}/{}/evidence", f.engagement);
    let detail_path = format!("{ENGAGEMENTS}/{}", f.engagement);

    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES
             ($1, 'check-in-period', 'Approved change', 'Fixture', 'manual/case', '2026-01-12T12:00:00Z', 'passed', 'Fixture'),
             ($1, 'check-late', 'Late change', 'Fixture', 'manual/case', '2026-01-20T00:00:00Z', 'passed', 'Fixture'),
             ($1, 'check-tombstoned', 'Tombstoned check', 'Fixture', 'manual/case', '2026-01-12T12:00:00Z', 'passed', 'Fixture'),
             ($1, 'check-cap-1', 'Cap check one', 'Fixture', 'manual/case', '2026-01-13T12:00:00Z', 'passed', 'Fixture'),
             ($1, 'check-cap-2', 'Cap check two', 'Fixture', 'manual/case', '2026-01-14T12:00:00Z', 'passed', 'Fixture')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let check_in = check_selection(&f.app, &f.operator, "check-in-period").await;
    let check_late = check_selection(&f.app, &f.operator, "check-late").await;
    let check_tombstoned = check_selection(&f.app, &f.operator, "check-tombstoned").await;
    let check_cap_1 = check_selection(&f.app, &f.operator, "check-cap-1").await;
    let check_cap_2 = check_selection(&f.app, &f.operator, "check-cap-2").await;

    let (status, finding) = call(
        &f.app,
        FINDINGS,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-evidence-finding",
            "title": "Synthetic external assessment",
            "scope": "Fixture",
            "testerMemberId": "tester",
            "remediationOwnerMemberId": "operator",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{finding}");
    let finding_id = finding["id"].as_str().unwrap().to_owned();
    let (status, report_in) = call(
        &f.app,
        &format!("{FINDINGS}/{finding_id}/reports"),
        &f.tester,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "tester",
            "requestId": "add-report-in",
            "assessedOn": "2026-01-15",
            "outcome": "finding_confirmed",
            "documentReference": "report-in.pdf",
            "documentDigest": format!("sha256:{}", "a".repeat(64)),
            "summary": "In-period report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_in}");
    let report_in_id = report_in["id"].as_str().unwrap().to_owned();
    let report_in_sel =
        json!({"kind": "report", "findingId": finding_id, "reportId": report_in_id});
    let (status, report_late) = call(
        &f.app,
        &format!("{FINDINGS}/{finding_id}/reports"),
        &f.tester,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "tester",
            "requestId": "add-report-late",
            "assessedOn": "2026-01-20",
            "outcome": "still_open",
            "documentReference": "report-late.pdf",
            "documentDigest": format!("sha256:{}", "d".repeat(64)),
            "summary": "Late report",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{report_late}");
    let report_late_id = report_late["id"].as_str().unwrap().to_owned();
    let report_late_sel =
        json!({"kind": "report", "findingId": finding_id, "reportId": report_late_id});

    let (status, manual_in) = call(
        &f.app,
        &format!("/api/controls/{}/manual-evidence", f.control),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-manual-in",
            "expectedRevision": 1,
            "title": "Custodian quarterly sign-off",
            "documentReference": "manual-in.pdf",
            "documentDigest": format!("sha256:{}", "b".repeat(64)),
            "evidenceOn": "2026-01-14",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual_in}");
    let manual_in_id = manual_in["evidence"]["id"].as_str().unwrap().to_owned();
    let manual_in_sel = json!({"controlId": f.control, "manualEvidenceId": manual_in_id});
    let (status, manual_late) = call(
        &f.app,
        &format!("/api/controls/{}/manual-evidence", f.control),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "requestId": "add-manual-late",
            "expectedRevision": 1,
            "title": "Late custodian sign-off",
            "documentReference": "manual-late.pdf",
            "documentDigest": format!("sha256:{}", "c".repeat(64)),
            "evidenceOn": "2026-01-25",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{manual_late}");
    let manual_late_id = manual_late["evidence"]["id"].as_str().unwrap().to_owned();
    let manual_late_sel = json!({"controlId": f.control, "manualEvidenceId": manual_late_id});

    let insert_prowler = |observed: &'static str, req: &'static str| {
        let pool = f.pool.clone();
        let workspace = f.workspace.clone();
        let control_id: i64 = f.control.parse().unwrap();
        async move {
            sqlx::query_scalar::<_, String>(
                "INSERT INTO control_prowler_evidence
                    (workspace_id, control_id, control_revision, scanner_version, account_id,
                     check_id, resource_id, observed_at, source_digest, reported_verdict,
                     reported_coverage, submitted_by_member_id, request_id)
                 VALUES ($1, $2, 1, '5.53.0', '111122223333',
                         's3_account_level_public_access_blocks',
                         'arn:aws:s3:us-east-1:111122223333:account', $3::text::timestamptz,
                         'sha256:' || md5($4) || md5($3), 'pass', 'partial', 'operator', $4)
                 RETURNING id::text",
            )
            .bind(&workspace)
            .bind(control_id)
            .bind(observed)
            .bind(req)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let prowler_in_id = insert_prowler("2026-01-13T12:00:00Z", "add-prowler-in").await;
    let prowler_late_id = insert_prowler("2026-01-25T12:00:00Z", "add-prowler-late").await;
    let prowler_in_sel = json!({
        "controlId": f.control,
        "controlRevision": 1,
        "prowlerEvidenceId": prowler_in_id,
    });
    let prowler_late_sel = json!({
        "controlId": f.control,
        "controlRevision": 1,
        "prowlerEvidenceId": prowler_late_id,
    });

    let save_statement = |req: &str, title: &str| {
        let app = f.app.clone();
        let operator = f.operator.clone();
        let workspace = f.workspace.clone();
        let control = f.control.clone();
        let req = req.to_owned();
        let title = title.to_owned();
        async move {
            let (status, saved) = call(
                &app,
                "/api/program/applicability-statements",
                &operator,
                Some(json!({
                    "workspaceId": workspace,
                    "memberId": "operator",
                    "requestId": req,
                    "title": title,
                    "entries": [{"controlId": control, "controlRevision": 1}],
                })),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{saved}");
            saved["statement"]["id"].as_str().unwrap().to_owned()
        }
    };
    let statement_id = save_statement("add-stmt-1", "First Statement").await;
    let second_statement_id = save_statement("add-stmt-2", "Second Statement").await;

    // Adding all 5 new evidence types pins them (201) and makes them readable to the reviewer.
    let all_five = json!({
        "workspaceId": f.workspace,
        "memberId": "operator",
        "selections": [check_in, report_in_sel],
        "manualEvidenceSelections": [manual_in_sel],
        "prowlerEvidenceSelections": [prowler_in_sel],
        "applicabilityStatementId": statement_id,
    });
    let (status, added) = call(&f.app, &path, &f.operator, Some(all_five.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["id"], f.engagement);
    assert_eq!(added["reviewItems"], 6, "{added}");

    let (status, detail) = call(&f.app, &detail_path, &f.auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{detail}");
    let selections = detail["selections"].as_array().unwrap();
    assert_eq!(selections.len(), 2, "{detail}");
    assert!(selections.iter().any(|item| {
        item["kind"] == "check"
            && item["checkId"] == "check-in-period"
            && item["evidenceRevisionDigest"] == check_in["evidenceRevisionDigest"]
    }));
    assert!(selections.iter().any(|item| {
        item["kind"] == "report"
            && item["findingId"] == finding_id
            && item["reportId"] == report_in_id
    }));
    let manual_items = detail["manualEvidenceSelections"].as_array().unwrap();
    assert_eq!(manual_items.len(), 1, "{detail}");
    assert_eq!(manual_items[0]["controlId"], f.control);
    assert_eq!(manual_items[0]["manualEvidenceId"], manual_in_id);
    let prowler_items = detail["prowlerEvidence"].as_array().unwrap();
    assert_eq!(prowler_items.len(), 1, "{detail}");
    assert_eq!(prowler_items[0]["controlId"], f.control);
    assert_eq!(prowler_items[0]["evidence"]["id"], prowler_in_id);
    assert_eq!(prowler_items[0]["evidence"]["controlRevision"], 1);
    assert_eq!(detail["applicabilityStatement"]["id"], statement_id);

    for direct_read in [
        format!(
            "{detail_path}/checks/check-in-period/revisions/{}",
            check_in["evidenceRevisionDigest"].as_str().unwrap()
        ),
        format!("{detail_path}/findings/{finding_id}/reports/{report_in_id}"),
        format!(
            "{detail_path}/controls/{}/manual-evidence/{manual_in_id}",
            f.control
        ),
        format!("{detail_path}/applicability-statement"),
    ] {
        let (status, body) = call(&f.app, &direct_read, &f.auditor, None).await;
        assert_eq!(status, StatusCode::OK, "{direct_read}: {body}");
    }

    // Repeating the same request is idempotent (200) and logs no extra event.
    let (status, again) = call(&f.app, &path, &f.operator, Some(all_five)).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    let events: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id = $1 AND audit_engagement_id = $2 AND kind = 'audit_engagement_evidence_added'",
    )
    .bind(&f.workspace)
    .bind(&f.engagement)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(events, 1);

    // Out-of-period check, report, manual evidence, and Prowler result return 409 selection_unavailable.
    for (label, extra, expected_record) in [
        (
            "late check",
            json!({"selections": [check_late]}),
            named("check", &check_late),
        ),
        (
            "late report",
            json!({"selections": [report_late_sel]}),
            named("report", &report_late_sel),
        ),
        (
            "late manual evidence",
            json!({"manualEvidenceSelections": [manual_late_sel]}),
            named("manual_evidence", &manual_late_sel),
        ),
        (
            "late prowler evidence",
            json!({"prowlerEvidenceSelections": [prowler_late_sel]}),
            named("prowler", &prowler_late_sel),
        ),
    ] {
        let mut body = f.actor("operator");
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        let (status, refused) = call(&f.app, &path, &f.operator, Some(body)).await;
        assert_eq!(status, StatusCode::CONFLICT, "{label}: {refused}");
        assert_eq!(
            refused["error"], "selection_unavailable",
            "{label}: {refused}"
        );
        let refused_items = refused["refused"].as_array().unwrap();
        assert_eq!(refused_items.len(), 1, "{label}: {refused}");
        assert_eq!(
            refused_items[0]["status"], "outside_period",
            "{label}: {refused}"
        );
        assert_eq!(
            refused_items[0]["record"], expected_record,
            "{label}: {refused}"
        );
    }

    // Attempting to attach a second distinct applicability statement returns 409 and keeps the first.
    let (status, second_stmt_refused) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "applicabilityStatementId": second_statement_id,
        })),
    )
    .await;
    assert_eq!(
        (status, second_stmt_refused["error"].clone()),
        (StatusCode::CONFLICT, json!("selection_unavailable")),
        "{second_stmt_refused}"
    );
    let (status, detail_after) = call(&f.app, &detail_path, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail_after}");
    assert_eq!(detail_after["applicabilityStatement"]["id"], statement_id);

    // Mismatched Prowler controlRevision for an already-held record returns 409 selection_unavailable.
    let (status, revision_mismatch) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "prowlerEvidenceSelections": [{
                "controlId": f.control,
                "controlRevision": 2,
                "prowlerEvidenceId": prowler_in_id,
            }],
        })),
    )
    .await;
    assert_eq!(
        (status, revision_mismatch["error"].clone()),
        (StatusCode::CONFLICT, json!("selection_unavailable")),
        "{revision_mismatch}"
    );

    // An applicability statement referencing a tombstoned receipt returns 409 evidence_tombstoned,
    // and an unknown statement returns 404 not_found.
    let (status, linked) = call(
        &f.app,
        &format!("/api/controls/{}/evidence-links", f.control),
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "expectedRevision": 1,
            "checkId": check_tombstoned["checkId"],
            "evidenceRevisionDigest": check_tombstoned["evidenceRevisionDigest"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    let tomb_statement_id = save_statement("add-stmt-tomb", "Tombstoned Receipt Statement").await;
    sqlx::query(
        "UPDATE checks SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = 'check-tombstoned'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let second_engagement = f.engagement_selecting("tombstone-target", &[&f.pin]).await;
    let second_path = format!("{ENGAGEMENTS}/{second_engagement}/evidence");
    let (status, tomb_refused) = call(
        &f.app,
        &second_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "applicabilityStatementId": tomb_statement_id,
        })),
    )
    .await;
    assert_eq!(
        (status, tomb_refused["error"].clone()),
        (StatusCode::CONFLICT, json!("evidence_tombstoned")),
        "{tomb_refused}"
    );
    let (status, missing_stmt) = call(
        &f.app,
        &second_path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "applicabilityStatementId": i64::MAX.to_string(),
        })),
    )
    .await;
    assert_eq!(
        (status, missing_stmt["error"].clone()),
        (StatusCode::NOT_FOUND, json!("not_found")),
        "{missing_stmt}"
    );

    // 50-record limit is enforced across all types combined (6 currently held: 1 document + 5 added).
    let mut filler_policies = Vec::new();
    for index in 0..(crate::audit_engagement::MAX_SELECTIONS - 7) {
        let policy = policy_in_force(&f, &format!("mixed-cap-{index}"), "2026-01-01").await;
        filler_policies.push(policy);
    }
    let (status, filled_to_49) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "policyIds": filler_policies,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{filled_to_49}");
    assert_eq!(
        call(
            &f.app,
            &path,
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "selections": [check_cap_1, check_cap_2],
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "audit_selection_limit"})
        )
    );
    // Already-held items sent alongside a new item filter idempotently without double-counting
    // toward the 50-record cap.
    let (status, at_50) = call(
        &f.app,
        &path,
        &f.operator,
        Some(json!({
            "workspaceId": f.workspace,
            "memberId": "operator",
            "selections": [check_in, check_cap_1],
            "applicabilityStatementId": statement_id,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{at_50}");
    let (status, detail_at_50) = call(&f.app, &detail_path, &f.operator, None).await;
    assert_eq!(status, StatusCode::OK, "{detail_at_50}");
    let held_total = detail_at_50["selections"].as_array().unwrap().len()
        + detail_at_50["manualEvidenceSelections"]
            .as_array()
            .unwrap()
            .len()
        + detail_at_50["prowlerEvidence"].as_array().unwrap().len()
        + usize::from(detail_at_50["applicabilityStatement"].is_object())
        + detail_at_50["documentVersions"].as_array().unwrap().len()
        + detail_at_50["policies"].as_array().unwrap().len();
    assert_eq!(held_total, crate::audit_engagement::MAX_SELECTIONS);
    assert_eq!(
        call(
            &f.app,
            &path,
            &f.operator,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": "operator",
                "selections": [check_cap_2],
            })),
        )
        .await,
        (
            StatusCode::CONFLICT,
            json!({"error": "audit_selection_limit"})
        )
    );
}
