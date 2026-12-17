use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Extension, Router,
    body::{Body, to_bytes},
    http::{Method, Request, StatusCode, header},
};
use open_compliance_core::canonical_json::sha256_prefixed as sha256;
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    api_tokens::tests::{Answer, Credentials, database, send},
    capabilities::Preset,
    control_register::tests::{ORIGIN, call, sign_in},
    evidence_documents::settings::DocumentLimits,
    evidence_store::EvidenceStore,
    handoff_package::{format::HANDOFF_FILE, test_support::files as handoff_files},
};

mod attribution_and_coverage;
mod creator_rights;
mod storage_and_idempotency;

const TOKENS: &str = "/api/api-tokens";
const CONTROLS: &str = "/api/controls";
const ACTIVITY: &str = "/api/workspace/activity";
const PDF: &[u8] = b"%PDF-1.7 synthetic quarterly access review export";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
    store: EvidenceStore,
    _store: tempfile::TempDir,
}

impl Fixture {
    async fn new(limits: DocumentLimits) -> Self {
        let pool = database().await;
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
        let app = crate::handoff_package::signed_app(
            AppState {
                pool: pool.clone(),
                evidence_store: Some(store.clone()),
                access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
                oidc: None,
                github: None,
            },
            Path::new("unused"),
        )
        .layer(Extension(limits));
        let workspace = access::random_token().unwrap();
        let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&workspace)
        .bind("operator")
        .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
        .execute(&pool)
        .await
        .unwrap();
        Self {
            pool,
            app,
            workspace,
            operator,
            store,
            _store: root,
        }
    }

    async fn member_with_presets(&self, member: &str, presets: &[Preset]) -> String {
        let cookie = sign_in(
            &self.pool,
            &self.app,
            &self.workspace,
            member,
            Role::Operator,
        )
        .await;
        sqlx::query(
            "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&self.workspace)
        .bind(member)
        .bind(presets)
        .execute(&self.pool)
        .await
        .unwrap();
        cookie
    }

    async fn control_owned_by(&self, title: &str, owner: &str, request_id: &str) -> String {
        let (status, control) = call(
            &self.app,
            CONTROLS,
            Some(&self.operator),
            Some(json!({"workspaceId":self.workspace,"memberId":"operator",
                "requestId":request_id,
                "title":title,"objective":"Review who can reach production.","scope":"Production",
                "ownerMemberId":owner,"applicability":"applicable","nextReviewOn":"2030-03-01"})),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{control}");
        control["control"]["id"].as_str().unwrap().to_owned()
    }

    async fn control(&self, title: &str) -> String {
        self.control_owned_by(
            title,
            "operator",
            &format!("control-{}", title.to_lowercase().replace(' ', "-")),
        )
        .await
    }

    async fn request_for(&self, control: &str, assignee: &str, request_id: &str) -> String {
        let (status, asked) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/evidence-requests"),
            Some(&self.operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":"operator","requestId":request_id,
                "expectedRevision":1,"assigneeMemberId":assignee,
                "prompt":"Upload the March access review export.","dueOn":"2030-01-02"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        asked["request"]["id"].as_str().unwrap().to_owned()
    }

    /// An evidence request on `control` assigned to the operator; its ID.
    async fn request(&self, control: &str, request_id: &str) -> String {
        self.request_for(control, "operator", request_id).await
    }

    async fn create_token_as(&self, cookie: &str, name: &str, body: Value) -> Answer {
        let register = send(
            &self.app,
            Method::GET,
            TOKENS,
            Credentials::Session(cookie),
            None,
        )
        .await;
        assert_eq!(register.status, StatusCode::OK, "{}", register.text);
        let mut request = json!({
            "requestId": format!("token-{}", name.to_lowercase().replace(' ', "-")),
            "name": name,
            "expiresOn": register.body["expiry"]["defaultExpiresOn"],
        });
        for (key, value) in body.as_object().unwrap() {
            request[key] = value.clone();
        }
        send(
            &self.app,
            Method::POST,
            TOKENS,
            Credentials::Session(cookie),
            Some(request),
        )
        .await
    }

    async fn create_token(&self, name: &str, body: Value) -> Answer {
        self.create_token_as(&self.operator, name, body).await
    }

    /// A token's value, created with `body`'s scopes and targets.
    async fn token(&self, name: &str, body: Value) -> String {
        let answer = self.create_token(name, body).await;
        assert_eq!(answer.status, StatusCode::OK, "{}", answer.text);
        answer.body["value"].as_str().unwrap().to_owned()
    }

    async fn upload_member_document(&self, request_id: &str, title: &str, bytes: &[u8]) -> Value {
        let encoded_title = title.replace(' ', "%20");
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/documents?workspaceId={}&memberId=operator&requestId={request_id}&title={encoded_title}\
                     &classification=internal&ownerMemberId=operator&fileName={request_id}.pdf&sha256={}",
                    self.workspace,
                    sha256(bytes)
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &self.operator)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes.to_vec()))
                .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body
    }

    async fn get(&self, path: &str) -> Value {
        let (status, body) = call(&self.app, path, Some(&self.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body
    }

    async fn count(&self, table: &str) -> i64 {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!(
            "SELECT count(*) FROM {table} WHERE workspace_id = $1"
        )))
        .bind(&self.workspace)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }

    fn object_count(&self) -> usize {
        let objects = self._store.path().join("objects");
        match fs::read_dir(objects) {
            Ok(entries) => entries.count(),
            Err(_) => 0,
        }
    }
}

/// What one upload sends besides its token and target.
struct File<'a> {
    key: &'a str,
    content_type: &'a str,
    file_name: &'a str,
    bytes: &'a [u8],
    sha256: String,
    extra: &'a str,
}

fn pdf(key: &str) -> File<'_> {
    File {
        key,
        content_type: "application/pdf",
        file_name: "access-review.pdf",
        bytes: PDF,
        sha256: sha256(PDF),
        extra: "",
    }
}

async fn upload(app: &Router, value: &str, path: &str, file: &File<'_>) -> Answer {
    let query = format!(
        "title=March%20access%20review&classification=internal&fileName={}&sha256={}&evidenceOn=2026-03-31{}",
        file.file_name, file.sha256, file.extra
    );
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("{path}?{query}"))
                .header(header::AUTHORIZATION, format!("Bearer {value}"))
                .header(header::CONTENT_TYPE, file.content_type)
                .header("Idempotency-Key", file.key)
                .body(Body::from(file.bytes.to_vec()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let headers = response.headers().clone();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    let text = String::from_utf8(bytes.to_vec()).unwrap();
    Answer {
        status,
        headers,
        body: serde_json::from_str(&text).unwrap_or(Value::Null),
        text,
    }
}

fn control_files(control: &str) -> String {
    format!("/api/v1/controls/{control}/files")
}

fn request_files(request: &str) -> String {
    format!("/api/v1/evidence-requests/{request}/files")
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_upload_token_uploads_only_to_the_controls_and_requests_it_names() {
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let named = fixture.control("Quarterly access review").await;
    let other = fixture.control("Backup restore test").await;
    let named_request = fixture.request(&named, "ask-named").await;
    let other_request = fixture.request(&named, "ask-other").await;
    let foreign = Fixture::new(DocumentLimits::default()).await;
    let foreign_control = foreign.control("Foreign control").await;

    // The upload scope names its targets; the register lists them.
    let created = fixture
        .create_token(
            "Evidence script",
            json!({"scopes":["upload_evidence"],"controls":[named],"evidenceRequests":[named_request]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.text);
    let row = &created.body["token"];
    assert_eq!(row["scopes"], json!(["upload_evidence"]));
    assert_eq!(
        row["controls"],
        json!([{"id": named, "title": "Quarterly access review"}])
    );
    assert_eq!(row["evidenceRequests"][0]["id"], json!(named_request));
    assert_eq!(row["evidenceRequests"][0]["controlId"], json!(named));
    let value = created.body["value"].as_str().unwrap().to_owned();
    let reader = fixture
        .token("Status reader", json!({"scopes":["read_status"]}))
        .await;

    // Anywhere else, and with any other scope, the token is refused as out of scope.
    let refusals_before = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'api_token_refused'",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    for (token, path) in [
        (&value, control_files(&other)),
        (&value, request_files(&other_request)),
        (&value, control_files(&foreign_control)),
        (&value, control_files("999999999")),
        (&value, control_files("not-a-control")),
        (&reader, control_files(&named)),
    ] {
        let refused = upload(&fixture.app, token, &path, &pdf("refused")).await;
        assert_eq!(
            refused.status,
            StatusCode::FORBIDDEN,
            "{path}: {}",
            refused.text
        );
        assert_eq!(refused.error(), "scope_not_granted", "{path}");
    }
    let refusals_after = sqlx::query_scalar::<_, i64>(
        "SELECT count(*) FROM access_events WHERE workspace_id = $1 AND kind = 'api_token_refused'",
    )
    .bind(&fixture.workspace)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(refusals_after - refusals_before, 6);
    assert_eq!(fixture.count("evidence_documents").await, 0);
    assert_eq!(foreign.count("evidence_documents").await, 0);

    // The named control takes the file: stored, pinned and labelled with the token.
    let stored = upload(&fixture.app, &value, &control_files(&named), &pdf("first")).await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
    assert_eq!(stored.body["controlId"], json!(named));
    assert_eq!(stored.body["evidenceRequestId"], Value::Null);
    assert_eq!(stored.body["digest"], json!(sha256(PDF)));
    let pins = fixture
        .get(&format!("{CONTROLS}/{named}/document-pins"))
        .await;
    let pins = pins["pins"].as_array().unwrap();
    assert_eq!(pins.len(), 1);
    assert_eq!(pins[0]["documentId"], stored.body["documentId"]);
    assert_eq!(pins[0]["evidenceOn"], "2026-03-31");
    assert_eq!(pins[0]["uploadedThrough"], "Evidence script");

    // An audit engagement that selects the pinned version names the token to its reviewer, and the
    // exported handoff package carries the same provenance.
    let auditor = sign_in(
        &fixture.pool,
        &fixture.app,
        &fixture.workspace,
        "auditor",
        Role::Reviewer,
    )
    .await;
    let (status, engagement) = call(
        &fixture.app,
        "/api/audit-engagements",
        Some(&fixture.operator),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":"engagement",
            "title":"March access review sample","periodFrom":"2026-03-01","periodUntil":"2026-04-30",
            "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31","reviewerMemberId":"auditor",
            "selections":[],"documentVersionSelections":[{"controlId":named.as_str(),"pinId":pins[0]["id"]}]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let engagement_id = engagement["id"].as_str().unwrap();
    let (status, released) = call(
        &fixture.app,
        &format!("/api/audit-engagements/{engagement_id}/release"),
        Some(&fixture.operator),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (status, reviewer_detail) = call(
        &fixture.app,
        &format!("/api/audit-engagements/{engagement_id}"),
        Some(&auditor),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{reviewer_detail}");
    assert_eq!(
        reviewer_detail["documentVersions"][0]["uploadedThrough"],
        "Evidence script"
    );
    let export_response = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!("/api/audit-engagements/{engagement_id}/export"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &auditor)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(
                    json!({"workspaceId":fixture.workspace,"memberId":"auditor"}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(export_response.status(), StatusCode::OK);
    let archive = to_bytes(export_response.into_body(), usize::MAX)
        .await
        .unwrap();
    let (_, handoff_bytes) = handoff_files(&archive)
        .into_iter()
        .find(|(name, _)| name == HANDOFF_FILE)
        .expect("handoff.json in archive");
    let handoff: Value = serde_json::from_slice(&handoff_bytes).unwrap();
    assert_eq!(
        handoff["documentVersions"][0]["uploadedThrough"],
        "Evidence script"
    );

    // The same key and upload again stores nothing new; another upload under it is refused.
    let again = upload(&fixture.app, &value, &control_files(&named), &pdf("first")).await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    assert_eq!(again.body["documentId"], stored.body["documentId"]);
    let mut changed = pdf("first");
    let changed_bytes = b"%PDF-1.7 another export".to_vec();
    changed.bytes = &changed_bytes;
    changed.sha256 = sha256(&changed_bytes);
    let reused = upload(&fixture.app, &value, &control_files(&named), &changed).await;
    assert_eq!(reused.status, StatusCode::CONFLICT, "{}", reused.text);
    assert_eq!(reused.error(), "idempotency_key_reused");
    let elsewhere = upload(
        &fixture.app,
        &value,
        &request_files(&named_request),
        &pdf("first"),
    )
    .await;
    assert_eq!(elsewhere.status, StatusCode::CONFLICT, "{}", elsewhere.text);
    assert_eq!(elsewhere.error(), "idempotency_key_reused");
    assert_eq!(fixture.count("evidence_documents").await, 1);
    assert_eq!(fixture.count("control_document_pins").await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn an_upload_to_an_evidence_request_is_submitted_for_review_and_says_it_came_through_the_api()
{
    let fixture = Fixture::new(DocumentLimits::default()).await;
    let control = fixture.control("Quarterly access review").await;
    let request = fixture.request(&control, "ask").await;
    let value = fixture
        .token(
            "Evidence script",
            json!({"scopes":["upload_evidence"],"evidenceRequests":[request]}),
        )
        .await;

    // The drawer offers the request while it waits for a submission.
    let choices = fixture
        .get("/api/api-tokens/upload-targets/evidence-requests")
        .await;
    assert_eq!(choices["evidenceRequests"][0]["id"], json!(request));
    let controls = fixture.get("/api/api-tokens/upload-targets/controls").await;
    assert_eq!(controls["controls"][0]["id"], json!(control));

    let stored = upload(
        &fixture.app,
        &value,
        &request_files(&request),
        &pdf("march"),
    )
    .await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
    assert_eq!(stored.body["evidenceRequestId"], json!(request));

    // Submitted under the token's creator, labelled with the token, and waiting for review.
    let detail = fixture
        .get(&format!("{CONTROLS}/{control}/evidence-requests/{request}"))
        .await;
    let submission = &detail["request"]["submission"];
    assert_eq!(detail["request"]["status"], "submitted");
    assert_eq!(submission["submittedByMemberId"], "operator");
    assert_eq!(
        submission["document"]["documentId"],
        stored.body["documentId"]
    );
    assert_eq!(submission["document"]["uploadedThrough"], "Evidence script");
    assert_eq!(detail["request"]["review"], Value::Null);
    let document = fixture
        .get(&format!(
            "/api/documents/{}",
            stored.body["documentId"].as_str().unwrap()
        ))
        .await;
    assert_eq!(
        document["versions"][0]["uploadedThrough"],
        "Evidence script"
    );

    // The request no longer waits for a submission: it leaves the choices and takes no other.
    let choices = fixture
        .get("/api/api-tokens/upload-targets/evidence-requests")
        .await;
    assert_eq!(choices["evidenceRequests"], json!([]));
    let again = upload(
        &fixture.app,
        &value,
        &request_files(&request),
        &pdf("march"),
    )
    .await;
    assert_eq!(again.status, StatusCode::OK, "{}", again.text);
    let another = upload(
        &fixture.app,
        &value,
        &request_files(&request),
        &pdf("april"),
    )
    .await;
    assert_eq!(another.status, StatusCode::CONFLICT, "{}", another.text);
    assert_eq!(another.error(), "evidence_request_already_submitted");
    assert_eq!(
        fixture.count("control_evidence_request_submissions").await,
        1
    );

    // Activity records the upload and the submission under the creator, with the token's name.
    let events = fixture.get(ACTIVITY).await;
    let named: Vec<&str> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| event["apiTokenName"] == "Evidence script")
        .map(|event| event["kind"].as_str().unwrap())
        .collect();
    assert!(named.contains(&"document_uploaded"), "{named:?}");
    assert!(named.contains(&"control_evidence_submitted"), "{named:?}");
    assert!(!events.to_string().contains(&value));
    service_upload_grants().await;
}

async fn service_upload_grants() {
    let f = Fixture::new(DocumentLimits::default()).await;
    let creator = f
        .member_with_presets(
            "creator",
            &[Preset::Administrator, Preset::ComplianceManager],
        )
        .await;
    let control = f.control("Operations").await;
    let request = f.request_for(&control, "creator", "ops").await;
    let created = f
        .create_token_as(
            &creator,
            "Collector",
            json!({"serviceAccount":true,"scopes":["upload_evidence","rotate_token"],
        "controls":[control],"evidenceRequests":[request]}),
        )
        .await;
    assert_eq!(created.status, StatusCode::OK, "{}", created.error());
    let account = created.body["token"]["serviceAccountId"].as_str().unwrap();
    let token = created.body["value"].as_str().unwrap();
    let (status, answer) = call(
        &f.app,
        &format!("{CONTROLS}/{control}/evidence-requests/{request}/reassign"),
        Some(&f.operator),
        Some(
            json!({"workspaceId":f.workspace,"memberId":"operator","requestId":"move",
        "assigneeMemberId":"operator","reason":"New owner."}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let path = request_files(&request);
    let first = upload(&f.app, token, &path, &pdf("request")).await;
    assert_eq!(first.status, StatusCode::CREATED, "{}", first.text);
    let review_path = format!("{CONTROLS}/{control}/evidence-requests/{request}/review");
    let (status, denied) = call(
        &f.app,
        &review_path,
        Some(&creator),
        Some(json!({
            "workspaceId":f.workspace,"memberId":"creator","requestId":"self-review",
            "attempt":1,"review":{"kind":"accepted","reason":"Complete export."}
        })),
    )
    .await;
    assert_eq!(status, StatusCode::FORBIDDEN, "{denied}");
    assert_eq!(denied["error"], "evidence_review_not_independent");

    let expiry = f.get(TOKENS).await["expiry"]["defaultExpiresOn"].clone();
    let rotation = send(
        &f.app,
        Method::POST,
        "/api/v1/service-account/tokens",
        Credentials::Token(token),
        Some(json!({"expiresOn":expiry})),
    )
    .await;
    assert_eq!(rotation.status, StatusCode::OK);
    let token = rotation.body["value"].as_str().unwrap();
    let (status, answer) = call(
        &f.app,
        "/api/members/creator/deactivate",
        Some(&f.operator),
        Some(json!({"workspaceId":f.workspace,"memberId":"operator","requestId":"leave"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{answer}");
    for (kind, id, path) in [
        ("request", &request, request_files(&request)),
        ("control", &control, control_files(&control)),
    ] {
        let posted = upload(&f.app, token, &path, &pdf(kind)).await;
        if kind == "request" {
            assert_eq!(posted.status, StatusCode::OK, "{}", posted.text);
            assert_eq!(posted.body, first.body);
        } else {
            assert_eq!(posted.status, StatusCode::CREATED, "{}", posted.text);
        }
        let revoked = send(
            &f.app,
            Method::POST,
            &format!("/api/service-accounts/{account}/grants/revoke"),
            Credentials::Session(&f.operator),
            Some(json!({"kind":kind,"id":id})),
        )
        .await;
        assert_eq!(revoked.status, StatusCode::OK, "{}", revoked.text);
        assert_eq!(
            upload(&f.app, token, &path, &pdf("again")).await.status,
            StatusCode::FORBIDDEN
        );
    }
    let events = f.get(ACTIVITY).await.to_string();
    assert!(events.contains("service_grant_added") && events.contains("service_grant_revoked"));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_token_upload_meets_the_document_limits_and_a_member_upload_names_no_token() {
    let fixture = Fixture::new(DocumentLimits::default().with_max_bytes(PDF.len())).await;
    let control = fixture.control("Quarterly access review").await;
    let value = fixture
        .token(
            "Evidence script",
            json!({"scopes":["upload_evidence"],"controls":[control]}),
        )
        .await;
    let path = control_files(&control);

    // The document library's own checks refuse what it would refuse from a member.
    let html = b"<html>synthetic</html>";
    let refused_type = File {
        key: "html",
        content_type: "text/html",
        file_name: "review.html",
        bytes: html,
        sha256: sha256(html),
        extra: "",
    };
    let answer = upload(&fixture.app, &value, &path, &refused_type).await;
    assert_eq!(
        answer.status,
        StatusCode::UNSUPPORTED_MEDIA_TYPE,
        "{}",
        answer.text
    );
    let large = [PDF, b" and one more line"].concat();
    let mut too_large = pdf("large");
    too_large.bytes = &large;
    too_large.sha256 = sha256(&large);
    let answer = upload(&fixture.app, &value, &path, &too_large).await;
    assert_eq!(
        answer.status,
        StatusCode::PAYLOAD_TOO_LARGE,
        "{}",
        answer.text
    );
    let mut mismatch = pdf("mismatch");
    mismatch.sha256 = sha256(b"other bytes");
    let answer = upload(&fixture.app, &value, &path, &mismatch).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    assert_eq!(answer.error(), "document_hash_mismatch");
    let mut period = pdf("period");
    period.extra = "&coversFrom=2026-03-01&coversTo=2026-03-31";
    let answer = upload(&fixture.app, &value, &path, &period).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    let mut no_key = pdf("");
    no_key.key = "Not A Key";
    let answer = upload(&fixture.app, &value, &path, &no_key).await;
    assert_eq!(answer.status, StatusCode::BAD_REQUEST, "{}", answer.text);
    assert_eq!(answer.error(), "idempotency_key_required");
    assert_eq!(fixture.count("evidence_documents").await, 0);

    // A token without targets, or targets without the scope, is refused at creation.
    for (body, status, error) in [
        (
            json!({"scopes":["upload_evidence"]}),
            StatusCode::BAD_REQUEST,
            "invalid_evidence_targets",
        ),
        (
            json!({"scopes":["read_status"],"controls":[control]}),
            StatusCode::BAD_REQUEST,
            "invalid_evidence_targets",
        ),
        (
            json!({"scopes":["upload_evidence"],"controls":["999999999"]}),
            StatusCode::UNPROCESSABLE_ENTITY,
            "unknown_evidence_target",
        ),
    ] {
        let answer = fixture.create_token("Refused", body.clone()).await;
        assert_eq!((answer.status, answer.error()), (status, error), "{body}");
    }

    // A member's own upload names no token; the token's does.
    let stored = upload(&fixture.app, &value, &path, &pdf("token")).await;
    assert_eq!(stored.status, StatusCode::CREATED, "{}", stored.text);
    let response = fixture
        .app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/documents?workspaceId={}&memberId=operator&requestId=member&title=Member%20upload\
                 &classification=internal&ownerMemberId=operator&fileName=member.pdf&sha256={}",
                fixture.workspace,
                sha256(PDF)
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, &fixture.operator)
            .header(header::CONTENT_TYPE, "application/pdf")
            .body(Body::from(PDF.to_vec()))
            .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(response.status(), StatusCode::CREATED);
    let documents = fixture.get("/api/documents").await;
    let through: Vec<Option<&str>> = documents["documents"]
        .as_array()
        .unwrap()
        .iter()
        .map(|document| document["currentVersion"]["uploadedThrough"].as_str())
        .collect();
    assert_eq!(through, vec![None, Some("Evidence script")]);
    let events = fixture.get(ACTIVITY).await;
    let uploads: Vec<(&str, Option<&str>)> = events["events"]
        .as_array()
        .unwrap()
        .iter()
        .filter(|event| {
            ["document_uploaded", "control_evidence_attached"]
                .contains(&event["kind"].as_str().unwrap())
        })
        .map(|event| {
            (
                event["kind"].as_str().unwrap(),
                event["apiTokenName"].as_str(),
            )
        })
        .collect();
    assert_eq!(
        uploads,
        vec![
            ("document_uploaded", None),
            ("control_evidence_attached", Some("Evidence script")),
            ("document_uploaded", Some("Evidence script")),
        ]
    );
}
