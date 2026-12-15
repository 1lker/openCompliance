use open_compliance_core::canonical_json::hex_lower;
use std::{collections::HashMap, fs, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{Months, Utc};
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
const ACCESS_REVIEW: &str = "access-review";
const BACKGROUND_CHECKS: &str = "background-checks";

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
async fn adopting_an_entry_attaches_its_named_items_once_and_lists_every_one_missing() {
    let f = fixture().await;
    let set = shipped::require_valid().unwrap();
    let created = f
        .adopt("adopt-items", &[ACCESS_REVIEW, BACKGROUND_CHECKS])
        .await;
    assert_eq!(created.len(), 2);
    for (entry, control) in &created {
        let expected: Vec<_> = set.of_entry(entry).collect();
        let items = f.items(control).await;
        assert!(!expected.is_empty());
        assert_eq!(items.len(), expected.len(), "{entry}");
        for (item, shipped) in items.iter().zip(&expected) {
            let definition = serde_json::to_value(shipped.definition()).unwrap();
            assert_eq!(item["libraryItemId"], shipped.id.as_str());
            for field in ["name", "type", "cadence", "providingRole", "need"] {
                assert_eq!(item[field], definition[field], "{field}");
                assert!(!item[field].as_str().unwrap().is_empty());
            }
            // A control with no evidence shows every item, required ones included, as missing.
            assert_eq!(item["state"], "missing");
            assert_eq!(item["status"], "active");
            assert_eq!(item["documentCount"], 0);
        }
    }
    let attached = f.item_count().await;

    // The same request again records nothing new, and the entry cannot be adopted twice.
    let (status, body) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&f.operator),
        Some(f.adoption("adopt-items", &[ACCESS_REVIEW, BACKGROUND_CHECKS])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    let (status, body) = call(
        &f.app,
        "/api/starter-controls/adoptions",
        Some(&f.operator),
        Some(f.adoption("adopt-again", &[ACCESS_REVIEW])),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(f.item_count().await, attached);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_linked_document_makes_an_item_current_and_one_older_than_the_interval_leaves_it_stale() {
    let f = fixture().await;
    let control = f.adopt("adopt-review", &[ACCESS_REVIEW]).await[0].1.clone();
    let records = f
        .item(&control, "access-review/access-review-records")
        .await;
    let population = f
        .item(&control, "access-review/review-population-source")
        .await;
    let document = f.upload("q3-access-review").await;

    // The team sets the collection interval; the shipped item leaves it open.
    assert_eq!(records["cadence"], "periodic");
    assert_eq!(records["interval"], Value::Null);
    let (status, revised) = f
        .revise(
            &control,
            &records,
            "quarterly",
            json!({"interval":"quarterly"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    assert_eq!(revised["item"]["revision"], 2);
    assert_eq!(revised["item"]["state"], "missing");

    let (status, linked) = f
        .link(
            &control,
            records["id"].as_str().unwrap(),
            "link-current",
            &document,
            today(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "current");
    assert_eq!(linked["item"]["documentCount"], 1);
    assert_eq!(
        linked["item"]["latestDocument"]["documentId"],
        document.as_str()
    );
    let due = today().checked_add_months(Months::new(3)).unwrap();
    assert_eq!(linked["item"]["dueOn"], json!(due));
    // The link is a pin of the exact version on the control.
    let (status, pins) = call(
        &f.app,
        &format!("/api/controls/{control}/document-pins"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{pins}");
    assert_eq!(pins["pins"].as_array().unwrap().len(), 1);
    // The same request again changes nothing.
    let (status, replay) = f
        .link(
            &control,
            records["id"].as_str().unwrap(),
            "link-current",
            &document,
            today(),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["item"]["documentCount"], 1);

    // A document dated before the interval window leaves the item stale.
    let (status, revised) = f
        .revise(
            &control,
            &population,
            "population-yearly",
            json!({"cadence":"periodic","interval":"yearly"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let old = today().checked_sub_months(Months::new(13)).unwrap();
    let (status, linked) = f
        .link(
            &control,
            population["id"].as_str().unwrap(),
            "link-old",
            &document,
            old,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "stale");

    // An item without an interval is current once any evidence is linked.
    let removals = f.item(&control, "access-review/review-removals").await;
    assert_eq!(removals["cadence"], "when_it_happens");
    let (status, linked) = f
        .link(
            &control,
            removals["id"].as_str().unwrap(),
            "link-removal",
            &document,
            old,
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "current");

    // A version that does not exist answers as missing.
    let (status, _) = f
        .link(
            &control,
            removals["id"].as_str().unwrap(),
            "link-none",
            "999999999",
            today(),
        )
        .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn not_applicable_needs_a_reason_keeps_who_and_when_and_is_never_current() {
    let f = fixture().await;
    let control = f.adopt("adopt-checks", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let rescreening = f.item(&control, "background-checks/rescreening").await;

    let (status, _) = f
        .revise(
            &control,
            &rescreening,
            "na-no-reason",
            json!({"status":"not_applicable"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .revise(
            &control,
            &rescreening,
            "na-blank",
            json!({"status":"not_applicable","notApplicableReason":"  "}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, _) = f
        .revise(
            &control,
            &rescreening,
            "reason-active",
            json!({"notApplicableReason":"No role changes"}),
        )
        .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, marked) = f
        .revise(
            &control,
            &rescreening,
            "na",
            json!({"status":"not_applicable","notApplicableReason":"Every role has the same access level"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{marked}");
    let marked = &marked["item"];
    assert_eq!(marked["state"], "not_applicable");
    assert_eq!(
        marked["notApplicableReason"],
        "Every role has the same access level"
    );
    assert_eq!(marked["revisedBy"]["id"], "operator");
    assert!(marked["revisedAt"].is_string());

    // Evidence linked to a not applicable item never makes it current.
    let document = f.upload("screening-letter").await;
    let (status, linked) = f
        .link(
            &control,
            marked["id"].as_str().unwrap(),
            "link-na",
            &document,
            today(),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["item"]["state"], "not_applicable");

    // A stale revision is refused; history keeps every revision.
    let (status, _) = f
        .revise(
            &control,
            &rescreening,
            "stale-edit",
            json!({"name":"Re-screening record"}),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);
    let (status, history) = call(
        &f.app,
        &format!(
            "/api/controls/{control}/evidence-items/{}/revisions",
            marked["id"].as_str().unwrap()
        ),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{history}");
    let revisions = history["revisions"].as_array().unwrap();
    assert_eq!(revisions.len(), 2);
    assert_eq!(revisions[0]["status"], "not_applicable");
    assert_eq!(revisions[1]["status"], "active");

    // Retiring takes the item off the control's list but keeps its history.
    let (status, retired) = f
        .revise(
            &control,
            marked,
            "retire",
            json!({"status":"retired","notApplicableReason":null}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    assert!(
        f.items(&control)
            .await
            .iter()
            .all(|item| item["id"] != marked["id"])
    );
    let (status, _) = f
        .link(
            &control,
            marked["id"].as_str().unwrap(),
            "link-retired",
            &document,
            today(),
        )
        .await;
    assert_eq!(status, StatusCode::CONFLICT);

    // Operators add their own items; a replay returns the same item and a reused request ID
    // with other content is refused.
    let own = json!({
        "workspaceId": f.workspace, "memberId": "operator", "requestId": "own-item",
        "name": "Signed screening consent", "description": "The candidate's signed consent to the check.",
        "type": "record", "cadence": "when_it_happens", "interval": null, "providingRole": "HR",
        "need": "suggested", "requiredWhen": null, "rule": null,
    });
    let path = format!("/api/controls/{control}/evidence-items");
    let (status, added) = call(&f.app, &path, Some(&f.operator), Some(own.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{added}");
    assert_eq!(added["item"]["libraryItemId"], Value::Null);
    assert_eq!(added["item"]["state"], "missing");
    let (status, again) = call(&f.app, &path, Some(&f.operator), Some(own.clone())).await;
    assert_eq!(status, StatusCode::OK, "{again}");
    assert_eq!(again["item"]["id"], added["item"]["id"]);
    let mut changed = own.clone();
    changed["name"] = "Another item".into();
    let (status, _) = call(&f.app, &path, Some(&f.operator), Some(changed)).await;
    assert_eq!(status, StatusCode::CONFLICT);
    let mut interval_without_period = own;
    interval_without_period["requestId"] = "own-interval".into();
    interval_without_period["interval"] = "yearly".into();
    let (status, _) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(interval_without_period),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_control_adopted_before_its_items_shipped_is_offered_them_and_never_changed_silently() {
    let f = fixture().await;
    let control = f.adopt("adopt-earlier", &[ACCESS_REVIEW]).await[0]
        .1
        .clone();
    // A control adopted before the item set shipped holds no items.
    for table in ["control_evidence_item_revisions", "control_evidence_items"] {
        let column = if table == "control_evidence_items" {
            "control_id"
        } else {
            "item_id"
        };
        let filter = if column == "control_id" {
            "control_id = $2::bigint".to_owned()
        } else {
            "item_id IN (SELECT id FROM control_evidence_items WHERE workspace_id = $1 AND control_id = $2::bigint)".to_owned()
        };
        sqlx::query(sqlx::AssertSqlSafe(format!(
            "DELETE FROM {table} WHERE workspace_id = $1 AND {filter}"
        )))
        .bind(&f.workspace)
        .bind(&control)
        .execute(&f.pool)
        .await
        .unwrap();
    }
    assert!(f.items(&control).await.is_empty());

    let path = format!("/api/controls/{control}/evidence-items/library-changes");
    let (status, offered) = call(&f.app, &path, Some(&f.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{offered}");
    let set = shipped::require_valid().unwrap();
    let expected: Vec<&str> = set
        .of_entry(ACCESS_REVIEW)
        .map(|item| item.id.as_str())
        .collect();
    let offered: Vec<&str> = offered["changes"]
        .as_array()
        .unwrap()
        .iter()
        .inspect(|change| assert_eq!(change["change"], "added"))
        .map(|change| change["libraryItemId"].as_str().unwrap())
        .collect();
    assert_eq!(offered, expected);
    // Reading the offer changes nothing.
    assert!(f.items(&control).await.is_empty());

    let apply = |request: &str, items: &[&str]| {
        json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": request,
            "version": set.version, "libraryItemIds": items,
        })
    };
    let (status, _) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(apply("take-none", &["access-review/no-such-item"])),
    )
    .await;
    assert_eq!(status, StatusCode::BAD_REQUEST);
    let (status, applied) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(apply("take-one", &[expected[0]])),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{applied}");
    assert_eq!(
        applied["changes"].as_array().unwrap().len(),
        expected.len() - 1
    );
    let items = f.items(&control).await;
    assert_eq!(items.len(), 1);
    assert_eq!(items[0]["libraryItemId"], expected[0]);
    assert_eq!(items[0]["state"], "missing");
    // The same request again answers the same and adds nothing; another choice under it is refused.
    let (status, replayed) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(apply("take-one", &[expected[0]])),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replayed}");
    assert_eq!(replayed["changes"], applied["changes"]);
    let (status, _) = call(
        &f.app,
        &path,
        Some(&f.operator),
        Some(apply("take-one", &[expected[1]])),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT);
    assert_eq!(f.items(&control).await.len(), 1);
    let mut stale = apply("take-stale", &[expected[1]]);
    stale["version"] = (set.version + 1).into();
    let (status, _) = call(&f.app, &path, Some(&f.operator), Some(stale)).await;
    assert_eq!(status, StatusCode::CONFLICT);

    // A control adopted with the current set is offered nothing.
    let fresh = f.adopt("adopt-current", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let (status, none) = call(
        &f.app,
        &format!("/api/controls/{fresh}/evidence-items/library-changes"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{none}");
    assert!(none["changes"].as_array().unwrap().is_empty());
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
async fn a_request_id_a_revision_used_cannot_add_an_item() {
    let f = fixture().await;
    let control = f.adopt("adopt-reuse", &[BACKGROUND_CHECKS]).await[0]
        .1
        .clone();
    let item = f.item(&control, "background-checks/rescreening").await;
    let (status, revised) = f
        .revise(
            &control,
            &item,
            "shared-request",
            json!({"name":"Re-screening record"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{revised}");
    let attached = f.item_count().await;

    let (status, refused) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "shared-request",
            "name": "Signed screening consent", "description": "The candidate's signed consent.",
            "type": "record", "cadence": "when_it_happens", "interval": null, "providingRole": "HR",
            "need": "suggested", "requiredWhen": null, "rule": null,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "request_id_reused");
    assert_eq!(f.item_count().await, attached);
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
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_newer_item_set_updates_the_chosen_items_and_keeps_their_state() {
    let f = fixture().await;
    let control = f.adopt("adopt-newer", &[ACCESS_REVIEW]).await[0].1.clone();
    let population = f
        .item(&control, "access-review/review-population-source")
        .await;
    let removals = f.item(&control, "access-review/review-removals").await;
    let untouched = f
        .item(&control, "access-review/access-review-records")
        .await;
    let (status, marked) = f
        .revise(
            &control,
            &population,
            "population-na",
            json!({"status":"not_applicable","notApplicableReason":"The directory lists every account"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{marked}");
    let version = shipped::require_valid().unwrap().version + 1;
    let path = library_path(&control);

    shipped::test_support::with_successor(
        &[
            ("access-review/review-population-source", "Population list"),
            ("access-review/review-removals", "Removal tickets"),
        ],
        async {
            let (status, offered) = call(&f.app, &path, Some(&f.operator), None).await;
            assert_eq!(status, StatusCode::OK, "{offered}");
            assert_eq!(offered["version"], version);
            let mut ids: Vec<&str> = offered["changes"]
                .as_array()
                .unwrap()
                .iter()
                .inspect(|change| assert_eq!(change["change"], "changed"))
                .map(|change| change["libraryItemId"].as_str().unwrap())
                .collect();
            ids.sort_unstable();
            assert_eq!(
                ids,
                [
                    "access-review/review-population-source",
                    "access-review/review-removals"
                ]
            );
            // Reading the offer changes nothing.
            assert_eq!(f.history(&control, &removals).await.len(), 1);

            let (status, applied) = call(
                &f.app,
                &path,
                Some(&f.operator),
                Some(f.apply_body("take-new-text", version, &ids)),
            )
            .await;
            assert_eq!(status, StatusCode::CREATED, "{applied}");
            assert!(applied["changes"].as_array().unwrap().is_empty());
        },
    )
    .await;

    // The new text is a new revision; the state the team gave the item stays.
    let items = f.items(&control).await;
    let find = |id: &Value| items.iter().find(|item| item["id"] == *id).unwrap();
    let population_now = find(&population["id"]);
    assert_eq!(population_now["name"], "Population list");
    assert_eq!(population_now["revision"], 3);
    assert_eq!(population_now["status"], "not_applicable");
    assert_eq!(
        population_now["notApplicableReason"],
        "The directory lists every account"
    );
    assert_eq!(population_now["state"], "not_applicable");
    let removals_now = find(&removals["id"]);
    assert_eq!(removals_now["name"], "Removal tickets");
    assert_eq!(removals_now["revision"], 2);
    assert_eq!(removals_now["status"], "active");
    assert_eq!(find(&untouched["id"])["revision"], 1);
    assert_eq!(f.history(&control, &removals).await.len(), 2);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_retired_item_is_neither_offered_nor_revised_by_a_newer_item_set() {
    let f = fixture().await;
    let control = f.adopt("adopt-retired", &[ACCESS_REVIEW]).await[0]
        .1
        .clone();
    let records = f
        .item(&control, "access-review/access-review-records")
        .await;
    let removals = f.item(&control, "access-review/review-removals").await;
    let (status, retired) = f
        .revise(
            &control,
            &records,
            "retire-records",
            json!({"status":"retired","notApplicableReason":null}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    let version = shipped::require_valid().unwrap().version + 1;
    let path = library_path(&control);

    shipped::test_support::with_successor(
        &[
            ("access-review/access-review-records", "Review records"),
            ("access-review/review-removals", "Removal tickets"),
        ],
        async {
            let (status, offered) = call(&f.app, &path, Some(&f.operator), None).await;
            assert_eq!(status, StatusCode::OK, "{offered}");
            let ids: Vec<&str> = offered["changes"]
                .as_array()
                .unwrap()
                .iter()
                .map(|change| change["libraryItemId"].as_str().unwrap())
                .collect();
            assert_eq!(ids, ["access-review/review-removals"]);

            let (status, refused) = call(
                &f.app,
                &path,
                Some(&f.operator),
                Some(f.apply_body(
                    "take-retired",
                    version,
                    &["access-review/access-review-records"],
                )),
            )
            .await;
            assert_eq!(status, StatusCode::BAD_REQUEST, "{refused}");
        },
    )
    .await;
    let history = f.history(&control, &records).await;
    assert_eq!(history.len(), 2);
    assert_eq!(history[0]["status"], "retired");
    assert_eq!(f.history(&control, &removals).await.len(), 1);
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
                "libraryItemIds": ["background-checks/screening-results"],
            })
        };
        vec![
            (base.clone(), None),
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
            (format!("{base}/library-changes"), None),
            (
                format!("{base}/library-changes"),
                Some(write("other-library")),
            ),
        ]
    };
    let missing = requests("999999999", "999999999");
    let real = requests(&control, &item_id);
    assert_eq!(missing.len(), 7);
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
}

struct ExpectedItem {
    id: &'static str,
    item_type: &'static str,
    cadence: &'static str,
    providing_role: &'static str,
    need: &'static str,
    has_required_when: bool,
}

impl Fixture {
    async fn activate_pack(&self, framework: &str, edition: &str, request: &str) {
        let (status, body) = call(
            &self.app,
            &format!("/api/framework-packs/shipped/{framework}/{edition}/activation"),
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": request,
                "active": true,
            })),
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{framework}/{edition}: {body}");
    }

    async fn adopt_for(
        &self,
        request: &str,
        packs: &[(&str, &str)],
        entries: &[&str],
    ) -> HashMap<String, String> {
        let library_version = library::require_valid().unwrap().version;
        let packs: Vec<Value> = packs
            .iter()
            .map(|(framework, edition)| json!({"framework": framework, "edition": edition}))
            .collect();
        let (status, body) = call(
            &self.app,
            "/api/starter-controls/adoptions",
            Some(&self.operator),
            Some(json!({
                "workspaceId": self.workspace,
                "memberId": "operator",
                "requestId": request,
                "libraryVersion": library_version,
                "packs": packs,
                "entryIds": entries,
                "shownEntryIds": entries,
                "ownerMemberId": "operator",
            })),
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
}

fn assert_shipped_item(item: &Value, expected: &ExpectedItem) {
    let id = expected.id;
    assert_eq!(item["libraryItemId"], id, "{id}");
    let name = item["name"].as_str().unwrap_or("");
    assert!(!name.trim().is_empty(), "{id}: missing name");
    let description = item["description"].as_str().unwrap_or("");
    assert!(!description.trim().is_empty(), "{id}: missing description");
    assert_eq!(item["type"], expected.item_type, "{id}");
    assert_eq!(item["cadence"], expected.cadence, "{id}");
    let cadence = item["cadence"].as_str();
    assert!(
        matches!(cadence, Some("kept_current" | "when_it_happens")),
        "{id}: unexpected cadence {}",
        item["cadence"]
    );
    assert_eq!(item["interval"], Value::Null, "{id}");
    assert_eq!(item["rule"], Value::Null, "{id}");
    assert_eq!(item["providingRole"], expected.providing_role, "{id}");
    assert_eq!(item["need"], expected.need, "{id}");
    if expected.has_required_when {
        let condition = item["requiredWhen"].as_str().unwrap_or("");
        assert!(
            !condition.trim().is_empty() && condition.starts_with(char::is_lowercase),
            "{id}: expected non-empty lowercase requiredWhen, got {}",
            item["requiredWhen"]
        );
    } else {
        assert_eq!(item["requiredWhen"], Value::Null, "{id}");
    }
    assert_eq!(item["state"], "missing", "{id}");
    assert_eq!(item["status"], "active", "{id}");
    assert_eq!(item["documentCount"], 0, "{id}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopting_the_seven_policy_controls_lists_three_shipped_items_on_each_control() {
    let f = fixture().await;
    f.activate_pack("iso-iec-27001", "2022", "iso").await;
    f.activate_pack("eu-gdpr", "2016-679", "gdpr").await;

    let expected: &[(&str, &[ExpectedItem])] = &[
        (
            "backup-policy",
            &[
                ExpectedItem {
                    id: "backup-policy/backup-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "IT",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "backup-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "backup-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "business-continuity-policy",
            &[
                ExpectedItem {
                    id: "business-continuity-policy/business-continuity-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Management",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "business-continuity-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "business-continuity-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "change-management-policy",
            &[
                ExpectedItem {
                    id: "change-management-policy/change-management-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Engineering",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "change-management-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "change-management-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "data-protection-policy",
            &[
                ExpectedItem {
                    id: "data-protection-policy/data-protection-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Legal and privacy",
                    need: "required",
                    has_required_when: true,
                },
                ExpectedItem {
                    id: "data-protection-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Legal and privacy",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "data-protection-policy/policy-distribution",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "HR",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "logging-and-monitoring-policy",
            &[
                ExpectedItem {
                    id: "logging-and-monitoring-policy/logging-and-monitoring-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "logging-and-monitoring-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "logging-and-monitoring-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "risk-management-policy",
            &[
                ExpectedItem {
                    id: "risk-management-policy/risk-management-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "required",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "risk-management-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "risk-management-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
        (
            "supplier-security-policy",
            &[
                ExpectedItem {
                    id: "supplier-security-policy/supplier-security-policy",
                    item_type: "document",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "supplier-security-policy/policy-approval-history",
                    item_type: "record",
                    cadence: "when_it_happens",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
                ExpectedItem {
                    id: "supplier-security-policy/policy-publication",
                    item_type: "record",
                    cadence: "kept_current",
                    providing_role: "Security",
                    need: "suggested",
                    has_required_when: false,
                },
            ],
        ),
    ];

    let entries: Vec<&str> = expected.iter().map(|(entry, _)| *entry).collect();
    let controls = f
        .adopt_for(
            "adopt-seven-policy-controls",
            &[
                ("aicpa-soc2-security", "2017"),
                ("iso-iec-27001", "2022"),
                ("eu-gdpr", "2016-679"),
            ],
            &entries,
        )
        .await;
    assert_eq!(controls.len(), 7);

    for (entry, expected_items) in expected {
        let control = &controls[*entry];
        let items = f.items(control).await;
        assert_eq!(items.len(), expected_items.len(), "{entry}");
        for expected_item in *expected_items {
            let listed = items
                .iter()
                .find(|item| item["libraryItemId"] == expected_item.id)
                .unwrap_or_else(|| panic!("{entry}: missing {}", expected_item.id));
            assert_shipped_item(listed, expected_item);
        }
    }
    assert_eq!(f.item_count().await, 21);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn adopting_the_eight_document_ref_controls_lists_each_added_shipped_item() {
    let f = fixture().await;
    let expected: &[(&str, ExpectedItem)] = &[
        (
            "risk-assessment",
            ExpectedItem {
                id: "risk-assessment/operational-planning-records",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Operations",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "awareness-training",
            ExpectedItem {
                id: "awareness-training/training-completion-records",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "HR",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "security-testing",
            ExpectedItem {
                id: "security-testing/penetration-test-report",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Security",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "logging-and-monitoring",
            ExpectedItem {
                id: "logging-and-monitoring/security-event-logs",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Engineering",
                need: "required",
                has_required_when: true,
            },
        ),
        (
            "cloud-services",
            ExpectedItem {
                id: "cloud-services/cloud-assurance-review",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Security",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "supplier-security",
            ExpectedItem {
                id: "supplier-security/supplier-reviews",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Security",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "business-continuity",
            ExpectedItem {
                id: "business-continuity/continuity-test-reports",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Operations",
                need: "suggested",
                has_required_when: false,
            },
        ),
        (
            "physical-access",
            ExpectedItem {
                id: "physical-access/provider-physical-assurance",
                item_type: "record",
                cadence: "when_it_happens",
                providing_role: "Security",
                need: "suggested",
                has_required_when: false,
            },
        ),
    ];

    let entries: Vec<&str> = expected.iter().map(|(entry, _)| *entry).collect();
    let controls = f
        .adopt_for(
            "adopt-document-ref-controls",
            &[("aicpa-soc2-security", "2017")],
            &entries,
        )
        .await;
    assert_eq!(controls.len(), 8);

    let set = shipped::require_valid().unwrap();
    for (entry, expected_item) in expected {
        let control = &controls[*entry];
        let items = f.items(control).await;
        assert_eq!(items.len(), set.of_entry(entry).count(), "{entry}");
        let added = items
            .iter()
            .find(|item| item["libraryItemId"] == expected_item.id)
            .unwrap_or_else(|| panic!("{entry}: missing {}", expected_item.id));
        assert_shipped_item(added, expected_item);
    }
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn automated_item_is_covered_by_rule_matched_and_explicitly_linked_checks() {
    let f = fixture().await;
    let control = f.adopt("adopt-change", &["change-approval"]).await[0]
        .1
        .clone();
    let rule_item = f
        .item(&control, "change-approval/change-approval-check")
        .await;
    let branch_item = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    assert_eq!(rule_item["state"], "missing");
    assert_eq!(rule_item["checkCount"], 0);
    assert!(rule_item["latestCheck"].is_null());

    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,'approval-na','Approval check NA','Synthetic','fixture/app','2026-12-09T09:00:00Z','not_applicable','github.change-approval@1'),
                ($1,'approval-pass','Approval check #101','Synthetic','fixture/app','2026-12-10T10:00:00Z','passed','github.change-approval@1'),
                ($1,'branch-pass','Branch protection #201','Synthetic','fixture/app','2026-12-10T11:00:00Z','passed','github.branch-protection@1')",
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
    let na_digest = digest_of("approval-na").await;
    let approval_digest = digest_of("approval-pass").await;
    let branch_digest = digest_of("branch-pass").await;

    // A not_applicable check linked to the control never covers the automated item.
    let (status, linked_na) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "approval-na", "evidenceRevisionDigest": na_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_na}");
    let after_na = f
        .item(&control, "change-approval/change-approval-check")
        .await;
    assert_eq!(after_na["state"], "missing");
    assert_eq!(after_na["checkCount"], 0);
    assert!(after_na["latestCheck"].is_null());

    // Linking a check matching the automated item's rule on the current revision covers it.
    let (status, linked_pass) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "approval-pass", "evidenceRevisionDigest": approval_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_pass}");
    let after_rule = f
        .item(&control, "change-approval/change-approval-check")
        .await;
    assert_eq!(after_rule["state"], "current", "{after_rule}");
    assert_eq!(after_rule["checkCount"], 1);
    assert_eq!(after_rule["latestCheck"]["checkId"], "approval-pass");
    assert_eq!(after_rule["latestCheck"]["result"], "passed");
    // Sibling item without a matching rule stays missing until explicitly linked.
    let sibling = f
        .item(&control, "change-approval/branch-protection-settings")
        .await;
    assert_eq!(sibling["state"], "missing");
    assert_eq!(sibling["checkCount"], 0);

    // Explicitly linking a check to an item pins it on the control and covers that item.
    let branch_item_id = branch_item["id"].as_str().unwrap();
    let (status, linked_item) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-branch-check",
            "checkId": "branch-pass", "evidenceRevisionDigest": branch_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked_item}");
    assert_eq!(linked_item["item"]["state"], "current");
    assert_eq!(linked_item["item"]["checkCount"], 1);
    assert_eq!(linked_item["item"]["latestCheck"]["checkId"], "branch-pass");

    // Replaying the same requestId returns 200 OK; reusing it for another check returns 409.
    let (status, replay) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-branch-check",
            "checkId": "branch-pass", "evidenceRevisionDigest": branch_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{replay}");
    assert_eq!(replay["item"]["checkCount"], 1);

    let (status, reused) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-branch-check",
            "checkId": "approval-pass", "evidenceRevisionDigest": approval_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{reused}");
    assert_eq!(reused["error"], "request_id_reused");

    // Explicitly linking the check also pinned it to the control's linked evidence list.
    let (status, links) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{links}");
    assert!(
        links["links"]
            .as_array()
            .unwrap()
            .iter()
            .any(|link| link["checkId"] == "branch-pass")
    );

    // A retired item refuses new check links.
    let (status, retired) = f
        .revise(
            &control,
            &branch_item,
            "retire-branch-item",
            json!({"status": "retired"}),
        )
        .await;
    assert_eq!(status, StatusCode::CREATED, "{retired}");
    let (status, refused) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-items/{branch_item_id}/checks"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "requestId": "link-after-retire",
            "checkId": "approval-pass", "evidenceRevisionDigest": approval_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "evidence_item_retired");
}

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
    let (status, _) = call(
        &f.app,
        &format!("/api/controls/{control}/evidence-links"),
        Some(&f.operator),
        Some(json!({
            "workspaceId": f.workspace, "memberId": "operator", "expectedRevision": 1,
            "checkId": "rev-approval", "evidenceRevisionDigest": approval_digest,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED);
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

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_starter_request_list_reads_how_ready_each_request_is_from_adopted_items() {
    let f = fixture().await;
    let read = |path: String| {
        let app = f.app.clone();
        let operator = f.operator.clone();
        async move {
            let (status, body) = call(&app, &path, Some(&operator), None).await;
            assert_eq!(status, StatusCode::OK, "{body}");
            body
        }
    };
    let request = |list: &Value, id: &str| {
        list["requests"]
            .as_array()
            .unwrap()
            .iter()
            .find(|request| request["id"] == id)
            .unwrap()
            .clone()
    };

    // Nothing adopted: every request is not set up, and SOC 2 is active.
    let lists = read("/api/audit-request-lists".to_owned()).await;
    let soc2 = &lists["lists"][0];
    assert_eq!(soc2["id"], "soc2-security");
    assert_eq!(soc2["frameworkActive"], true);
    assert_eq!(soc2["counts"]["notSetUp"], soc2["requestCount"]);

    // Adopting the access review entry makes its request missing, item by item.
    let control = f.adopt("adopt-review", &[ACCESS_REVIEW]).await[0].1.clone();
    let list = read("/api/audit-request-lists/soc2-security".to_owned()).await;
    let reviews = request(&list, "access-reviews");
    assert_eq!(reviews["key"], "soc2-security/access-reviews");
    assert_eq!(reviews["readiness"], "missing");
    for item in reviews["items"].as_array().unwrap() {
        assert_eq!(item["state"], "missing");
        assert_eq!(item["controlId"], control.as_str());
    }
    assert_eq!(list["counts"]["missing"], 1);
    assert_eq!(request(&list, "org-chart")["readiness"], "not_set_up");
    assert_eq!(
        request(&list, "org-chart")["items"][0]["state"],
        Value::Null
    );

    // Evidence for every item makes it ready.
    let document = f.upload("q4-access-review").await;
    for (index, item) in f.items(&control).await.iter().enumerate() {
        if reviews["items"]
            .as_array()
            .unwrap()
            .iter()
            .any(|listed| listed["itemId"] == item["id"])
        {
            let (status, body) = f
                .link(
                    &control,
                    item["id"].as_str().unwrap(),
                    &format!("link-{index}"),
                    &document,
                    today(),
                )
                .await;
            assert_eq!(status, StatusCode::CREATED, "{body}");
        }
    }
    let list = read("/api/audit-request-lists/soc2-security".to_owned()).await;
    assert_eq!(request(&list, "access-reviews")["readiness"], "ready");
    assert_eq!(list["counts"]["ready"], 1);

    let (status, body) = call(
        &f.app,
        "/api/audit-request-lists/no-such-list",
        Some(&f.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{body}");
}
