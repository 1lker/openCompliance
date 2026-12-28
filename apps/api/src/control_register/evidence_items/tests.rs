use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::Utc;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use sqlx::PgPool;
use tempfile::TempDir;
use tower::ServiceExt;

use super::shipped;
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    control_register::{
        starter_controls::library,
        tests::{ORIGIN, call, sign_in},
    },
    evidence_store::EvidenceStore,
};

const DATABASE: &str = "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL";
const SOC2: &str = "/api/framework-packs/shipped/aicpa-soc2-security/2017";
/// Largest answer a test reads.
const DOWNLOAD_MAX: usize = 1024 * 1024;
const ACCESS_REVIEW: &str = "access-review";
const BACKGROUND_CHECKS: &str = "background-checks";

/// Posts `body` and returns the answer's bytes as text, for a file whose entries are not compressed.
async fn download(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, String) {
    let request = Request::post(path)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), DOWNLOAD_MAX).await.unwrap();
    (status, String::from_utf8_lossy(&bytes).into_owned())
}

struct Fixture {
    _root: TempDir,
    pool: PgPool,
    app: Router,
    workspace: String,
    operator: String,
}

async fn fixture() -> Fixture {
    let pool = crate::test_support::connect_and_migrate_env(DATABASE).await;
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let workspace = access::random_token().unwrap();
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let (status, body) = call(
        &app,
        &format!("{SOC2}/activation"),
        Some(&operator),
        Some(json!({"workspaceId":workspace,"memberId":"operator","requestId":"activate-soc2","active":true})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    Fixture {
        _root: root,
        pool,
        app,
        workspace,
        operator,
    }
}

impl Fixture {
    fn adoption(&self, request: &str, entries: &[&str]) -> Value {
        json!({
            "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
            "libraryVersion": crate::control_register::starter_controls::library::require_valid().unwrap().version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": entries, "shownEntryIds": entries, "ownerMemberId": "operator"
        })
    }

    /// Adopts the entries and returns the created control ID per entry.
    async fn adopt(&self, request: &str, entries: &[&str]) -> Vec<(String, String)> {
        let (status, body) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(self.adoption(request, entries)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["adoption"]["created"]
            .as_array()
            .unwrap()
            .iter()
            .map(|created| {
                (
                    created["entryId"].as_str().unwrap().to_owned(),
                    created["controlId"].as_str().unwrap().to_owned(),
                )
            })
            .collect()
    }

    async fn items(&self, control: &str) -> Vec<Value> {
        let (status, body) = call(
            &self.app,
            &format!("/api/controls/{control}/evidence-items"),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
        body["items"].as_array().unwrap().clone()
    }

    async fn item(&self, control: &str, library_item: &str) -> Value {
        self.items(control)
            .await
            .into_iter()
            .find(|item| item["libraryItemId"] == library_item)
            .unwrap()
    }

    async fn item_count(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM control_evidence_items WHERE workspace_id = $1")
            .bind(&self.workspace)
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// Uploads a document and returns its ID.
    async fn upload(&self, name: &str) -> String {
        let bytes = format!("%PDF-1.7 synthetic {name}").into_bytes();
        let digest = format!("sha256:{}", hex_lower(Sha256::digest(&bytes)));
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(format!(
                    "/api/documents?workspaceId={}&memberId=operator&requestId=upload-{name}&title={name}\
                     &classification=confidential&ownerMemberId=operator&fileName={name}.pdf&sha256={digest}",
                    self.workspace
                ))
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, &self.operator)
                .header(header::CONTENT_TYPE, "application/pdf")
                .body(Body::from(bytes))
                .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let body: Value =
            serde_json::from_slice(&to_bytes(response.into_body(), usize::MAX).await.unwrap())
                .unwrap();
        assert_eq!(status, StatusCode::CREATED, "{body}");
        body["document"]["id"].as_str().unwrap().to_owned()
    }

    async fn link(
        &self,
        control: &str,
        item: &str,
        request: &str,
        document: &str,
        evidence_on: chrono::NaiveDate,
    ) -> (StatusCode, Value) {
        call(
            &self.app,
            &format!("/api/controls/{control}/evidence-items/{item}/documents"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
                "documentId": document, "version": 1, "evidenceOn": evidence_on,
            })),
        )
        .await
    }

    async fn revise(
        &self,
        control: &str,
        item: &Value,
        request: &str,
        change: Value,
    ) -> (StatusCode, Value) {
        let mut body = json!({
            "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
            "expectedRevision": item["revision"], "status": item["status"],
            "notApplicableReason": item["notApplicableReason"],
            "name": item["name"], "description": item["description"], "type": item["type"],
            "cadence": item["cadence"], "interval": item["interval"],
            "providingRole": item["providingRole"], "need": item["need"],
            "requiredWhen": item["requiredWhen"], "rule": item["rule"],
        });
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        call(
            &self.app,
            &format!(
                "/api/controls/{control}/evidence-items/{}/revisions",
                item["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            Some(body),
        )
        .await
    }
}

fn today() -> chrono::NaiveDate {
    Utc::now().date_naive()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_operators_of_the_workspace_reach_evidence_items() {
    let f = fixture().await;
    let control = f.adopt("adopt-roles", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let item = f
        .item(&control, "background-checks/screening-results")
        .await;
    let item_id = item["id"].as_str().unwrap();
    let document = f.upload("screening").await;
    let list = format!("/api/controls/{control}/evidence-items");
    let revise = format!("{list}/{item_id}/revisions");
    let link = format!("{list}/{item_id}/documents");
    let library = format!("{list}/library-changes");
    let write = |member: &str, request: &str| {
        json!({
            "workspaceId": f.workspace, "memberId": member, "requestId": request,
            "expectedRevision": 1, "status": "active", "name": "Screening result",
            "description": "The outcome of the check.", "type": "record", "cadence": "when_it_happens",
            "providingRole": "HR", "need": "suggested", "documentId": document, "version": 1,
            "evidenceOn": today(), "libraryItemIds": ["background-checks/screening-results"],
        })
    };
    for (member, role) in [
        ("reviewer", Role::Reviewer),
        ("tester", Role::Tester),
        ("participant", Role::Participant),
    ] {
        let cookie = sign_in(&f.pool, &f.app, &f.workspace, member, role).await;
        for (path, body) in [
            (list.clone(), None),
            (list.clone(), Some(write(member, "denied-add"))),
            (revise.clone(), None),
            (revise.clone(), Some(write(member, "denied-revise"))),
            (link.clone(), Some(write(member, "denied-link"))),
            (library.clone(), None),
            (library.clone(), Some(write(member, "denied-library"))),
        ] {
            let (status, refused) = call(&f.app, &path, Some(&cookie), body).await;
            assert_eq!(status, StatusCode::FORBIDDEN, "{member} {path} {refused}");
        }
    }
    let unchanged = f
        .item(&control, "background-checks/screening-results")
        .await;
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(unchanged["documentCount"], 0);

    // Another workspace's control and item read exactly like missing ones.
    let foreign_workspace = access::random_token().unwrap();
    let foreign = sign_in(
        &f.pool,
        &f.app,
        &foreign_workspace,
        "operator",
        Role::Operator,
    )
    .await;
    let (missing_status, missing) = call(
        &f.app,
        "/api/controls/999999999/evidence-items",
        Some(&foreign),
        None,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    let (status, body) = call(&f.app, &list, Some(&foreign), None).await;
    assert_eq!((status, &body), (missing_status, &missing));
    let (status, body) = call(&f.app, &revise, Some(&foreign), None).await;
    assert_eq!((status, &body), (missing_status, &missing));
    let mut foreign_write = write("operator", "foreign-revise");
    foreign_write["workspaceId"] = foreign_workspace.clone().into();
    let (status, body) = call(&f.app, &revise, Some(&foreign), Some(foreign_write.clone())).await;
    assert_eq!((status, &body), (missing_status, &missing));
    foreign_write["requestId"] = "foreign-link".into();
    let (status, body) = call(&f.app, &link, Some(&foreign), Some(foreign_write)).await;
    assert_eq!((status, &body), (missing_status, &missing));
    let unchanged = f
        .item(&control, "background-checks/screening-results")
        .await;
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(unchanged["documentCount"], 0);
}

fn library_path(control: &str) -> String {
    format!("/api/controls/{control}/evidence-items/library-changes")
}

impl Fixture {
    fn apply_body(&self, request: &str, version: i32, items: &[&str]) -> Value {
        json!({
            "workspaceId": self.workspace, "memberId": "operator", "requestId": request,
            "version": version, "libraryItemIds": items,
        })
    }

    async fn history(&self, control: &str, item: &Value) -> Vec<Value> {
        let (status, history) = call(
            &self.app,
            &format!(
                "/api/controls/{control}/evidence-items/{}/revisions",
                item["id"].as_str().unwrap()
            ),
            Some(&self.operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{history}");
        history["revisions"].as_array().unwrap().clone()
    }

    /// Takes every item off the control, as a control adopted before the items shipped holds none.
    async fn forget_items(&self, control: &str) {
        let control: i64 = control.parse().unwrap();
        for statement in [
            "DELETE FROM control_evidence_item_revisions WHERE workspace_id = $1
             AND item_id IN (SELECT id FROM control_evidence_items WHERE workspace_id = $1 AND control_id = $2)",
            "DELETE FROM control_evidence_items WHERE workspace_id = $1 AND control_id = $2",
        ] {
            sqlx::query(statement)
                .bind(&self.workspace)
                .bind(control)
                .execute(&self.pool)
                .await
                .unwrap();
        }
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_replayed_revision_with_the_largest_expected_revision_is_refused() {
    let f = fixture().await;
    let control = f.adopt("adopt-largest", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let item = f.item(&control, "background-checks/rescreening").await;
    let (status, revised) = f
        .revise(
            &control,
            &item,
            "first-edit",
            json!({"name":"Re-screening record"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");

    let (status, refused) = f
        .revise(
            &control,
            &item,
            "first-edit",
            json!({"name":"Re-screening record","expectedRevision": i32::MAX}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "request_id_reused");
    assert_eq!(f.history(&control, &item).await.len(), 2);

    // A workspace that works with SOC 2 alone owes no Statement of Applicability; ISO/IEC 27001 asks for one.
    let control = f.adopt("adopt-risks", &["risk-assessment"]).await[0]
        .1
        .clone();
    let asks_for_statement = async || {
        let items = f.items(&control).await;
        assert!(!items.is_empty());
        items
            .iter()
            .any(|item| item["libraryItemId"] == "risk-assessment/statement-of-applicability")
    };
    assert!(!asks_for_statement().await);
    let activate_iso = async |request: &str, active: bool| {
        let (status, body) = call(
            &f.app,
            "/api/framework-packs/shipped/iso-iec-27001/2022/activation",
            Some(&f.operator),
            Some(json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": request, "active": active})),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{body}");
    };
    activate_iso("activate-iso", true).await;
    assert!(asks_for_statement().await);
    // A control without its items is offered the statement only while the program asks for one.
    f.forget_items(&control).await;
    let offers_statement = async || {
        let path = format!("/api/controls/{control}/evidence-items/library-changes");
        let (status, offered) = call(&f.app, &path, Some(&f.operator), None).await;
        assert_eq!(status, StatusCode::OK, "{offered}");
        let changes = offered["changes"].as_array().unwrap();
        assert!(!changes.is_empty());
        changes
            .iter()
            .any(|change| change["libraryItemId"] == "risk-assessment/statement-of-applicability")
    };
    assert!(offers_statement().await);
    activate_iso("deactivate-iso", false).await;
    assert!(!offers_statement().await);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_library_apply_replayed_with_another_item_set_version_is_refused() {
    let f = fixture().await;
    let control = f.adopt("adopt-replay", &[ACCESS_REVIEW]).await[0].1.clone();
    let current = shipped::require_valid().unwrap().version;
    let path = library_path(&control);
    let items = ["access-review/review-removals"];

    // An item the control does not hold: the replay must name the version the first request did.
    f.forget_items(&control).await;
    let (status, applied) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(f.apply_body("take-added", current, &items)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{applied}");
    let (status, _) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(f.apply_body("take-added", current, &items)),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    let (status, refused) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(f.apply_body("take-added", 999, &items)),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "request_id_reused");

    // An item a newer set changed: the same holds for the revision the request recorded.
    shipped::test_support::with_successor(
        &[("access-review/review-removals", "Removal tickets")],
        async {
            let later = current + 1;
            let (status, applied) = call(
                &f.app,
                &path,
                Some(&f.operator),
                Some(f.apply_body("take-changed", later, &items)),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{applied}");
            let (status, _) = call(
                &f.app,
                &path,
                Some(&f.operator),
                Some(f.apply_body("take-changed", later, &items)),
            )
            .await;
            assert_eq!(status, StatusCode::OK);
            let (status, refused) = call(
                &f.app,
                &path,
                Some(&f.operator),
                Some(f.apply_body("take-changed", 999, &items)),
            )
            .await;
            assert_eq!(status, StatusCode::CONFLICT, "{refused}");
            assert_eq!(refused["error"], "request_id_reused");
        },
    )
    .await;
    let held = f.item(&control, "access-review/review-removals").await;
    assert_eq!(held["name"], "Removal tickets");
    assert_eq!(f.history(&control, &held).await.len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn every_evidence_item_route_answers_another_workspace_like_a_missing_control() {
    let f = fixture().await;
    let control = f.adopt("adopt-foreign", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let item = f
        .item(&control, "background-checks/screening-results")
        .await;
    let item_id = item["id"].as_str().unwrap().to_owned();
    // A workspace of its own, with an operator and a document no one else can read.
    let other = fixture().await;
    let other_document = other.upload("other-screening").await;
    let attached = f.item_count().await;

    // One request per route, from the other workspace's operator, against this workspace's control
    // and item and against a control and item that do not exist.
    let requests = |control: &str, item: &str| -> Vec<(String, Option<Value>)> {
        let base = format!("/api/controls/{control}/evidence-items");
        let write = |request: &str| {
            json!({
                "workspaceId": other.workspace, "memberId": "operator", "requestId": request,
                "expectedRevision": 1, "status": "active", "name": "Screening result",
                "description": "The outcome of the check.", "type": "record",
                "cadence": "when_it_happens", "interval": null, "providingRole": "HR",
                "need": "suggested", "requiredWhen": null, "rule": null,
                "documentId": other_document, "version": 1, "evidenceOn": today(),
                "kind": "statement",
                "libraryItemIds": ["background-checks/screening-results"],
            })
        };
        vec![
            (base.clone(), None),
            (format!("/api/controls/{control}/tests"), None),
            (format!("/api/required-documents?after={item}"), None),
            (base.clone(), Some(write("other-add"))),
            (format!("{base}/{item}/revisions"), None),
            (
                format!("{base}/{item}/revisions"),
                Some(write("other-revise")),
            ),
            (
                format!("{base}/{item}/documents"),
                Some(write("other-link")),
            ),
            (format!("{base}/record-choices"), None),
            (
                format!("{base}/{item}/records"),
                Some(write("other-record")),
            ),
            (
                format!("{base}/{item}/records/1/unlink"),
                Some(write("other-unlink")),
            ),
            (format!("{base}/library-changes"), None),
            (
                format!("{base}/library-changes"),
                Some(write("other-library")),
            ),
        ]
    };
    let missing = requests("999999999", "999999999");
    let real = requests(&control, &item_id);
    assert_eq!(missing.len(), 12);
    for ((missing_path, missing_body), (path, body)) in missing.into_iter().zip(real) {
        let (missing_status, missing_answer) = call(
            &other.app,
            &missing_path,
            Some(&other.operator),
            missing_body,
        )
        .await;
        assert_eq!(missing_status, StatusCode::NOT_FOUND, "{missing_path}");
        let (status, answer) = call(&other.app, &path, Some(&other.operator), body).await;
        assert_eq!(
            (status, &answer),
            (missing_status, &missing_answer),
            "{path}"
        );
    }
    assert_eq!(f.item_count().await, attached);
    let unchanged = f
        .item(&control, "background-checks/screening-results")
        .await;
    assert_eq!(unchanged["revision"], 1);
    assert_eq!(unchanged["documentCount"], 0);

    // A document version of another workspace cannot be linked, though the ID exists.
    let (missing_status, missing_answer) = f
        .link(&control, &item_id, "link-missing", "999999999", today())
        .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    let (status, answer) = f
        .link(&control, &item_id, "link-other", &other_document, today())
        .await;
    assert_eq!((status, &answer), (missing_status, &missing_answer));
    let (status, pins) = call(
        &f.app,
        &format!("/api/controls/{control}/document-pins"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pins}");
    assert!(pins["pins"].as_array().unwrap().is_empty());
    assert_eq!(
        f.item(&control, "background-checks/screening-results")
            .await["documentCount"],
        0
    );

    // A file already on the control is linked to its item, never attached a second time.
    let document = f.upload("screening").await;
    let evidence_day = today();
    let pin = |request: &str| {
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": request,
            "documentId": document, "version": 1, "evidenceOn": evidence_day, "expectedRevision": 1,
        })
    };
    let pins_path = format!("/api/controls/{control}/document-pins");
    let (status, answer) = call(&f.app, &pins_path, Some(&f.operator), Some(pin("pin"))).await;
    assert_eq!(status, StatusCode::CREATED, "{answer}");
    let mut linked = Value::Null;
    for (request, expected) in [
        ("link-attached", StatusCode::CREATED),
        ("link-attached", StatusCode::OK),
        ("link-attached-again", StatusCode::OK),
    ] {
        let (status, answer) = f
            .link(&control, &item_id, request, &document, evidence_day)
            .await;
        assert_eq!(status, expected, "{answer}");
        assert_eq!(answer["item"]["documentCount"], 1, "{answer}");
        linked = answer;
    }
    let (_, pins) = call(&f.app, &pins_path, Some(&f.operator), None).await;
    assert_eq!(pins["pins"].as_array().unwrap().len(), 1, "{pins}");

    // A document linked by mistake comes off the item and the control, only for its own workspace,
    // and once; the activity keeps what it was and who had linked it, and it can be linked again.
    let pin = linked["item"]["latestDocument"]["pinId"].as_str().unwrap();
    let path = format!("/api/controls/{control}/document-pins/{pin}");
    let (missing_status, missing_answer) = remove(
        &other.app,
        "/api/controls/999999999/document-pins/999999999",
        &other.operator,
    )
    .await;
    assert_eq!(missing_status, StatusCode::NOT_FOUND);
    assert_eq!(
        remove(&other.app, &path, &other.operator).await,
        (missing_status, missing_answer)
    );
    let (status, removed) = remove(&f.app, &path, &f.operator).await;
    assert_eq!(status, StatusCode::OK, "{removed}");
    assert_eq!(removed["access"]["memberId"], "operator");
    let (status, again) = remove(&f.app, &path, &f.operator).await;
    assert_eq!(
        (status, &again["error"]),
        (StatusCode::CONFLICT, &json!("link_already_ended"))
    );
    let unlinked = f
        .item(&control, "background-checks/screening-results")
        .await;
    assert_eq!(unlinked["state"], "missing");
    assert_eq!(unlinked["documentCount"], 0);
    let (_, pins) = call(
        &f.app,
        &format!("/api/controls/{control}/document-pins"),
        Some(&f.operator),
        None,
    )
    .await;
    assert!(pins["pins"].as_array().unwrap().is_empty());
    let (_, activity) = call(
        &f.app,
        "/api/workspace/activity?kind=control_evidence_removed",
        Some(&f.operator),
        None,
    )
    .await;
    let event = &activity["events"][0];
    assert_eq!(event["memberId"], "operator", "{activity}");
    assert_eq!(event["linkedEvidence"]["title"], "screening");
    assert_eq!(event["linkedEvidence"]["version"], 1);
    assert_eq!(event["linkedEvidence"]["linkedBy"]["id"], "operator");
    let (status, linked) = f
        .link(&control, &item_id, "link-again", &document, today())
        .await;
    assert_eq!(status, StatusCode::CREATED);
    assert_eq!(linked["item"]["state"], "current");

    // The control says something else afterwards: the document keeps counting and is marked, until a member
    // confirms it for the revision they read. A new owner and review date alone do not mark it.
    let holder = sign_in(&f.pool, &f.app, &f.workspace, "holder", Role::Operator).await;
    sqlx::query("UPDATE workspace_members SET presets = ARRAY['control_owner']::member_preset[] WHERE workspace_id = $1 AND member_id = 'holder'")
        .bind(&f.workspace).execute(&f.pool).await.unwrap();
    let revisions = format!("/api/controls/{control}/revisions");
    let mut item = Value::Null;
    for (revision, change) in [
        (
            1,
            json!({"nextReviewOn": "2031-01-01", "ownerMemberId": "holder"}),
        ),
        (2, json!({"objective": "Screen contractors too."})),
    ] {
        assert!(item["latestDocument"]["changedControlRevision"].is_null());
        let (_, held) = call(&f.app, &revisions, Some(&f.operator), None).await;
        let current = &held["revisions"][0];
        let mut body = json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": format!("change-{revision}"),
            "expectedRevision": revision, "title": current["title"], "objective": current["objective"],
            "scope": current["scope"], "ownerMemberId": current["ownerMemberId"],
            "applicability": current["applicability"], "nextReviewOn": current["nextReviewOn"],
        });
        for (key, value) in change.as_object().unwrap() {
            body[key] = value.clone();
        }
        let (status, revised) = call(&f.app, &revisions, Some(&f.operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{revised}");
        item = f
            .item(&control, "background-checks/screening-results")
            .await;
    }
    assert_eq!(item["state"], "current");
    assert_eq!(item["latestDocument"]["changedControlRevision"], 3);
    let pin = item["latestDocument"]["pinId"].as_str().unwrap();
    let confirm = format!("/api/controls/{control}/document-pins/{pin}/confirm");
    let input = |revision: i32| json!({"workspaceId": f.workspace, "memberId": "operator", "expectedRevision": revision});
    let (status, stale) = call(&f.app, &confirm, Some(&f.operator), Some(input(2))).await;
    assert_eq!(
        (status, &stale["error"]),
        (StatusCode::CONFLICT, &json!("revision_changed"))
    );
    let (status, foreign) = call(
        &other.app,
        &confirm,
        Some(&other.operator),
        Some(
            json!({"workspaceId": other.workspace, "memberId": "operator", "expectedRevision": 3}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{foreign}");
    // The control's owner may confirm, but not a document they may not read: it answers like a missing pin.
    sqlx::query(
        "WITH review AS (
             INSERT INTO access_reviews (workspace_id, request_id, system_name, source, due_on, reviewer_member_id, started_by_member_id)
             VALUES ($1, 'review', 'Members', 'workspace_members', current_date, 'operator', 'operator') RETURNING workspace_id, id)
         INSERT INTO access_review_evidence (workspace_id, review_id, document_id) SELECT workspace_id, id, $2 FROM review",
    )
    .bind(&f.workspace)
    .bind(document.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let as_holder =
        json!({"workspaceId": f.workspace, "memberId": "holder", "expectedRevision": 3});
    let missing = format!("/api/controls/{control}/document-pins/999999999/confirm");
    let (status, unreadable) = call(&f.app, &confirm, Some(&holder), Some(as_holder.clone())).await;
    assert_eq!(status, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&f.app, &missing, Some(&holder), Some(as_holder.clone())).await,
        (status, unreadable)
    );
    let (status, confirmed) = call(&f.app, &confirm, Some(&f.operator), Some(input(3))).await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");
    let item = f
        .item(&control, "background-checks/screening-results")
        .await;
    assert!(item["latestDocument"]["changedControlRevision"].is_null());
    let (_, activity) = call(
        &f.app,
        "/api/workspace/activity?kind=control_evidence_confirmed",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(activity["events"].as_array().unwrap().len(), 1);
    assert_eq!(
        activity["events"][0]["linkedEvidence"]["title"],
        "screening"
    );

    // An item's row speaks for its newest document while the item is active; the pinned document says it otherwise.
    let on_item = async || {
        let path = format!("/api/controls/{control}/document-pins");
        let (_, held) = call(&f.app, &path, Some(&f.operator), None).await;
        let pins = held["pins"].as_array().unwrap().iter();
        pins.map(|pin| pin["newestOnItem"].as_bool().unwrap())
            .collect::<Vec<_>>()
    };
    assert_eq!(on_item().await, [true]);
    let newer = f.upload("screening-later").await;
    let (status, linked) = f
        .link(&control, &item_id, "link-newer", &newer, today())
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(on_item().await, [true, false]);
    // The owner may confirm a document they can read.
    let newer_pin = linked["item"]["latestDocument"]["pinId"].as_str().unwrap();
    let readable = format!("/api/controls/{control}/document-pins/{newer_pin}/confirm");
    let (status, confirmed) = call(&f.app, &readable, Some(&holder), Some(as_holder)).await;
    assert_eq!(status, StatusCode::OK, "{confirmed}");

    // The control's evidence as a ZIP, whose entries are stored as they are: each member gets the files they may
    // open, and another workspace's control answers like a missing one.
    let archive = format!("/api/controls/{control}/evidence-archive");
    let hidden = format!("documents/{document}/v1/");
    let open = format!("documents/{newer}/v1/");
    // A linked statement nobody approved is named as left out.
    sqlx::query(
        "INSERT INTO control_evidence_item_records (workspace_id, item_id, control_id, kind, matched_by_template)
         VALUES ($1, $2, $3, 'statement', true)",
    )
    .bind(&f.workspace)
    .bind(item_id.parse::<i64>().unwrap())
    .bind(control.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    for (member, cookie, reads_all) in [("operator", &f.operator, true), ("holder", &holder, false)]
    {
        let (_, summary) = call(&f.app, &archive, Some(cookie), None).await;
        assert_eq!(
            json!([summary["documents"], summary["leftOut"]]),
            if reads_all {
                json!([2, 1])
            } else {
                json!([1, 2])
            },
            "{summary}"
        );
        let body = json!({"workspaceId": f.workspace, "memberId": member});
        let (status, zip) = download(&f.app, &archive, cookie, body).await;
        assert_eq!(status, StatusCode::OK, "{zip}");
        assert!(zip.contains(&open));
        assert_eq!(zip.contains(&hidden), reads_all, "{member}");
    }
    let past = format!("{archive}?from=2020-01-01&to=2020-12-31");
    let (_, summary) = call(&f.app, &past, Some(&f.operator), None).await;
    assert_eq!(summary["documents"], 0, "{summary}");
    // A day the database cannot hold is a wrong request, not a failure of the server.
    let out_of_range = format!("{archive}?from=-9999-01-01&to=2020-12-31");
    let (status, _) = call(&f.app, &out_of_range, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    // A period keeps older evidence while it is valid and marks what expired in it, a partial scan says so beside
    // its verdict, and a statement approved later stays out.
    sqlx::query(
        "WITH records AS (
             INSERT INTO control_manual_evidence
                 (workspace_id, control_id, control_revision, title, document_reference, evidence_on, valid_until,
                  submitted_by_member_id, request_id)
             VALUES ($1, $2, 1, 'Lapsed record', 'ref-1', '2019-12-01', '2020-02-01', 'operator', 'archive-1'),
                    ($1, $2, 1, 'Older record', 'ref-2', '2019-12-01', NULL, 'operator', 'archive-2'))
         INSERT INTO control_prowler_evidence
             (workspace_id, control_id, control_revision, scanner_version, account_id, check_id, resource_id,
              observed_at, source_digest, reported_verdict, reported_coverage, submitted_by_member_id, request_id)
         VALUES ($1, $2, 1, '5.53.0', '111122223333', 's3_account_level_public_access_blocks',
                 'arn:aws:s3:us-east-1:111122223333:account', '2020-03-01T12:00:00Z',
                 'sha256:' || repeat('9', 64), 'pass', 'partial', 'operator', 'archive-scan')",
    )
    .bind(&f.workspace)
    .bind(control.parse::<i64>().unwrap())
    .execute(&f.pool)
    .await
    .unwrap();
    let mut soa = json!({"workspaceId": f.workspace, "memberId": "operator", "requestId": "archive-soa",
        "title": "Statement"});
    let versions = "/api/iso-27001/soa-versions";
    let (status, draft) = call(&f.app, versions, Some(&f.operator), Some(soa.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{draft}");
    let version = format!("{versions}/{}", draft["version"]["id"].as_str().unwrap());
    let decision = json!({"workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
        "entries": [{"annexACode": "A.5.1", "applicable": true, "implementationStatus": "implemented"}]});
    let request = Request::put(&version)
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, &f.operator)
        .header(header::CONTENT_TYPE, "application/json")
        .body(Body::from(decision.to_string()))
        .unwrap();
    let decided = f.app.clone().oneshot(request).await.unwrap().status();
    assert_eq!(decided, StatusCode::OK);
    let approve = format!("{version}/approve");
    soa.as_object_mut().unwrap().remove("title");
    soa["expectedRevision"] = json!(2);
    soa["singleOperator"] = json!(true);
    soa["approvalNote"] = json!("Synthetic approval");
    let (status, approved) = call(&f.app, &approve, Some(&f.operator), Some(soa)).await;
    assert_eq!(status, StatusCode::OK, "{approved}");
    let in_period = json!({"from": "2020-01-01", "to": "2020-12-31"});
    for (period, statement) in [(json!({}), true), (in_period, false)] {
        let mut body = json!({"workspaceId": f.workspace, "memberId": "operator"});
        body.as_object_mut()
            .unwrap()
            .extend(period.as_object().unwrap().clone());
        let (status, zip) = download(&f.app, &archive, &f.operator, body).await;
        assert_eq!(status, StatusCode::OK, "{zip}");
        assert!(zip.contains("Expired: valid until 2020-02-01"), "{zip}");
        assert!(zip.contains(",pass,partial,"), "{zip}");
        assert_eq!(zip.contains("Older record"), statement, "{zip}");
        assert_eq!(
            zip.contains("statements/statement-of-applicability-v1.json"),
            statement,
            "{zip}"
        );
    }
    let framework = format!("{SOC2}/evidence-archive");
    let (_, summary) = call(&f.app, &framework, Some(&f.operator), None).await;
    assert_eq!(summary["documents"], 2, "{summary}");
    let (status, _) = call(&f.app, &framework, Some(&holder), None).await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    let as_other = json!({"workspaceId": other.workspace, "memberId": "operator"});
    let foreign = download(&other.app, &archive, &other.operator, as_other.clone()).await;
    let missing = "/api/controls/999999999/evidence-archive";
    assert_eq!(foreign.0, StatusCode::NOT_FOUND);
    assert_eq!(
        foreign,
        download(&other.app, missing, &other.operator, as_other).await
    );
    let (status, set_aside) = f
        .revise(
            &control,
            &linked["item"],
            "set-aside",
            json!({"status": "not_applicable", "notApplicableReason": "No contractors."}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{set_aside}");
    assert_eq!(on_item().await, [false, false]);
}

async fn remove(app: &Router, path: &str, cookie: &str) -> (StatusCode, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::delete(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

impl Fixture {}

async fn post_raw(app: &Router, path: &str, cookie: &str, body: Value) -> (StatusCode, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::post(path)
                .header(header::ORIGIN, ORIGIN)
                .header(header::COOKIE, cookie)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 1024 * 1024)
        .await
        .unwrap()
        .to_vec();
    (status, bytes)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn link_check_enforces_cross_workspace_not_applicable_tombstone_stale_digest_and_repeat_link()
{
    let f = fixture().await;
    let control = f.adopt("adopt-link-bounds", &["change-approval"]).await[0]
        .1
        .clone();
    let branch_item = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    let item_id = branch_item["id"].as_str().unwrap().to_owned();

    // Seed checks in this workspace: passing, not_applicable (unpinned & pre-pinned), tombstoned.
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule,tombstoned_at)
         VALUES ($1,'chk-pass','Branch protection pass','Synthetic','fixture/app','2026-12-10T10:00:00Z','passed','github.branch-protection@1',NULL),
                ($1,'chk-na-unpinned','NA unpinned','Synthetic','fixture/app','2026-12-10T10:00:00Z','not_applicable','github.branch-protection@1',NULL),
                ($1,'chk-na-pinned','NA pre-pinned','Synthetic','fixture/app','2026-12-10T10:00:00Z','not_applicable','github.branch-protection@1',NULL),
                ($1,'chk-tomb','Tombstoned check','Synthetic','fixture/app','2026-12-10T10:00:00Z','passed','github.branch-protection@1',statement_timestamp())",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    // Seed a foreign workspace with its own control, item, and passing check.
    let foreign_ws = access::random_token().unwrap();
    let foreign_op = sign_in(&f.pool, &f.app, &foreign_ws, "operator", Role::Operator).await;
    let (s, act) = call(
        &f.app,
        &format!("{SOC2}/activation"),
        Some(&foreign_op),
        Some(json!({"workspaceId":foreign_ws,"memberId":"operator","requestId":"foreign-act","active":true})),
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{act}");
    let (s, adopted) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&foreign_op),
        Some(json!({
            "workspaceId": foreign_ws, "memberId": "operator", "requestId": "foreign-adopt",
            "libraryVersion": library::require_valid().unwrap().version,
            "packs": [{"framework": "aicpa-soc2-security", "edition": "2017"}],
            "entryIds": ["change-approval"], "shownEntryIds": ["change-approval"], "ownerMemberId": "operator"
        })),
    )
    .await;
    assert_eq!(s, StatusCode::CREATED, "{adopted}");
    let foreign_control = adopted["adoption"]["created"][0]["controlId"]
        .as_str()
        .unwrap()
        .to_owned();
    let (s, f_items) = call(
        &f.app,
        &format!("/api/controls/{foreign_control}/evidence-items"),
        Some(&foreign_op),
        None,
    )
    .await;
    assert_eq!(s, StatusCode::OK, "{f_items}");
    let foreign_item = f_items["items"][0]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'foreign-chk','Foreign check','Synthetic','foreign/app','2026-12-10T10:00:00Z','passed','github.branch-protection@1')",
    )
    .bind(&foreign_ws)
    .execute(&f.pool)
    .await
    .unwrap();

    let digest_of = |cookie: String, check_id: &'static str| {
        let app = f.app.clone();
        async move {
            let (status, review) = call(
                &app,
                &format!("/api/checks/{check_id}/review"),
                Some(&cookie),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let pass_digest = digest_of(f.operator.clone(), "chk-pass").await;
    let na_unpinned_digest = digest_of(f.operator.clone(), "chk-na-unpinned").await;
    let na_pinned_digest = digest_of(f.operator.clone(), "chk-na-pinned").await;
    let foreign_digest = digest_of(foreign_op.clone(), "foreign-chk").await;
    let stale_digest = format!("sha256:{}", "9".repeat(64));

    // Pre-pin chk-na-pinned directly on the control via /evidence-links to ensure link_check also
    // refuses an already-pinned not_applicable check.
    let (status, pinned_na) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "chk-na-pinned", "evidenceRevisionDigest": na_pinned_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pinned_na}");

    // 1. Cross-workspace 404 is byte-identical to missing record for check, item, and control.
    let missing_control_resp = post_raw(
        &f.app,
        "/api/controls/999999999/evidence-items/999999999/checks",
        &f.operator,
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "missing-ctrl",
            "checkId": "chk-pass", "evidenceRevisionDigest": pass_digest,
        }),
    )
    .await;
    assert_eq!(missing_control_resp.0, StatusCode::NOT_FOUND);

    let foreign_control_resp = post_raw(
        &f.app,
        &format!("/api/controls/{foreign_control}/evidence-items/{foreign_item}/checks"),
        &f.operator,
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "foreign-ctrl",
            "checkId": "chk-pass", "evidenceRevisionDigest": pass_digest,
        }),
    )
    .await;
    assert_eq!(foreign_control_resp, missing_control_resp);

    let foreign_item_resp = post_raw(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{foreign_item}/checks"),
        &f.operator,
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "foreign-item",
            "checkId": "chk-pass", "evidenceRevisionDigest": pass_digest,
        }),
    )
    .await;
    assert_eq!(foreign_item_resp, missing_control_resp);

    let missing_check_resp = post_raw(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        &f.operator,
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "missing-chk",
            "checkId": "no-such-check", "evidenceRevisionDigest": foreign_digest,
        }),
    )
    .await;
    let foreign_check_resp = post_raw(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        &f.operator,
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "foreign-chk",
            "checkId": "foreign-chk", "evidenceRevisionDigest": foreign_digest,
        }),
    )
    .await;
    assert_eq!(missing_check_resp.0, StatusCode::NOT_FOUND);
    assert_eq!(foreign_check_resp, missing_check_resp);

    // 2. not_applicable checks (both unpinned and pre-pinned) are refused with 409
    //    evidence_check_not_applicable and write zero rows to control_evidence_item_checks.
    for (req_id, chk, dig) in [
        ("link-na-unpinned", "chk-na-unpinned", &na_unpinned_digest),
        ("link-na-pinned", "chk-na-pinned", &na_pinned_digest),
    ] {
        let (status, refused) = call(
            &f.app,
            &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace, "memberId": "operator", "requestId": req_id,
                "checkId": chk, "evidenceRevisionDigest": dig,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CONFLICT, "{req_id}: {refused}");
        assert_eq!(refused["error"], "evidence_check_not_applicable");
    }
    let item_check_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_evidence_item_checks WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(item_check_rows, 0);
    let unpinned_na_links: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_evidence_links
         WHERE workspace_id = $1 AND check_id = 'chk-na-unpinned'",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(unpinned_na_links, 0);

    // 3. Tombstoned check returns 409 evidence_tombstoned.
    let (status, tomb) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-tomb",
            "checkId": "chk-tomb", "evidenceRevisionDigest": stale_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{tomb}");
    assert_eq!(tomb["error"], "evidence_tombstoned");

    // 4. Stale evidenceRevisionDigest returns 409 evidence_revision_changed.
    let (status, stale) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-stale",
            "checkId": "chk-pass", "evidenceRevisionDigest": stale_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{stale}");
    assert_eq!(stale["error"], "evidence_revision_changed");

    // 5. Initial link returns 201 Created; repeat link with a new requestId returns 200 OK
    //    without duplicating rows.
    let (status, first) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-first",
            "checkId": "chk-pass", "evidenceRevisionDigest": pass_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{first}");
    assert_eq!(first["item"]["checkCount"], 1);

    let (status, repeat) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-repeat-new-id",
            "checkId": "chk-pass", "evidenceRevisionDigest": pass_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{repeat}");
    assert_eq!(repeat["item"]["checkCount"], 1);
    let item_check_rows: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM control_evidence_item_checks WHERE workspace_id = $1",
    )
    .bind(&f.workspace)
    .fetch_one(&f.pool)
    .await
    .unwrap();
    assert_eq!(item_check_rows, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn explicitly_linked_check_is_scoped_to_current_control_revision_and_excludes_tombstoned_checks()
 {
    let f = fixture().await;
    let control = f.adopt("adopt-rev-scope", &["change-approval"]).await[0]
        .1
        .clone();
    let rule_item = f
        .item(&control, "change-approval/change-approval-check")
        .await;
    let branch_item = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    let branch_item_id = branch_item["id"].as_str().unwrap().to_owned();

    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'rev-approval','Approval pass','Synthetic','fixture/app','2026-12-10T10:00:00Z','passed','github.change-approval@1'),
                ($1,'rev-branch','Branch pass','Synthetic','fixture/app','2026-12-10T11:00:00Z','passed','github.branch-protection@1')",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();

    let digest_of = |check_id: &'static str| {
        let app = f.app.clone();
        let operator = f.operator.clone();
        async move {
            let (status, review) = call(
                &app,
                &format!("/api/checks/{check_id}/review"),
                Some(&operator),
                None,
            )
            .await;
            assert_eq!(status, StatusCode::OK, "{review}");
            review["evidenceRevisionDigest"]
                .as_str()
                .unwrap()
                .to_owned()
        }
    };
    let approval_digest = digest_of("rev-approval").await;
    let branch_digest = digest_of("rev-branch").await;

    // Link rule-matched check to control rev 1 and explicit check to branch item on rev 1.
    // The check is unlinked in between: the rule-matched item loses it, and it can be linked again.
    for is_unlinked in [true, false] {
        let links = format!("/api/controls/{control}/evidence-links");
        let (status, attached) = call(
            &f.app,
            &links,
            Some(&f.operator),
            Some(json!({
                "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
                "checkId": "rev-approval", "evidenceRevisionDigest": approval_digest,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED);
        if is_unlinked {
            let link = attached["link"]["id"].as_str().unwrap();
            let (status, _) = remove(&f.app, &format!("{links}/{link}"), &f.operator).await;
            assert_eq!(status, StatusCode::OK);
            let item = f
                .item(&control, "change-approval/change-approval-check")
                .await;
            assert_eq!(item["state"], "missing");
        }
    }
    let (status, linked) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "rev1-explicit",
            "checkId": "rev-branch", "evidenceRevisionDigest": branch_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "current");
    assert_eq!(
        f.item(&control, "change-approval/change-approval-check")
            .await["state"],
        "current"
    );
    assert_eq!(rule_item["state"], "missing");

    // Revise the control to revision 2: header freshness, rule-matched item, and explicitly
    // linked item must all agree (never_provided / missing).
    let (status, revs) = call(
        &f.app,
        &format!("/api/controls/{control}/revisions"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revs}");
    let current = &revs["revisions"][0];
    let (status, revised) = call(
        &f.app,
        &format!("/api/controls/{control}/revisions"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "revise-to-2",
            "expectedRevision": 1,
            "title": current["title"], "objective": "Updated approval objective.",
            "scope": current["scope"], "ownerMemberId": current["ownerMemberId"],
            "applicability": current["applicability"], "nextReviewOn": current["nextReviewOn"],
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["control"]["revision"], 2);
    assert_eq!(revised["control"]["freshness"]["state"], "never_provided");

    let rule_after_rev2 = f
        .item(&control, "change-approval/change-approval-check")
        .await;
    let branch_after_rev2 = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    assert_eq!(rule_after_rev2["state"], "missing", "{rule_after_rev2}");
    assert_eq!(rule_after_rev2["checkCount"], 0);
    assert!(rule_after_rev2["latestCheck"].is_null());
    assert_eq!(branch_after_rev2["state"], "missing", "{branch_after_rev2}");
    assert_eq!(branch_after_rev2["checkCount"], 0);
    assert!(branch_after_rev2["latestCheck"].is_null());

    // Re-link explicitly on revision 2 -> becomes current again; then tombstone the check ->
    // both item coverage and header freshness stop counting it.
    let (status, relinked) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "rev2-explicit",
            "checkId": "rev-branch", "evidenceRevisionDigest": branch_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{relinked}");
    assert_eq!(relinked["item"]["state"], "current");

    sqlx::query(
        "UPDATE checks SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND id = 'rev-branch'",
    )
    .bind(&f.workspace)
    .execute(&f.pool)
    .await
    .unwrap();
    let branch_after_tomb = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    assert_eq!(branch_after_tomb["state"], "missing", "{branch_after_tomb}");
    assert_eq!(branch_after_tomb["checkCount"], 0);
    assert!(branch_after_tomb["latestCheck"].is_null());

    let (status, revs_after_tomb) = call(
        &f.app,
        &format!("/api/controls/{control}/revisions"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{revs_after_tomb}");
    assert_eq!(
        revs_after_tomb["revisions"][0]["freshness"]["state"],
        "never_provided"
    );
}
