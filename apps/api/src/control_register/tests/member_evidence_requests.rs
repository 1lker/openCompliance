use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt};

use sha2::{Digest as _, Sha256};

use super::*;
use crate::evidence_store::EvidenceStore;

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    _store: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let pool = crate::test_support::connect_and_migrate_env(
            "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
        )
        .await;
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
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
        Self {
            pool,
            app,
            workspace: access::random_token().unwrap(),
            _store: root,
        }
    }

    async fn member(&self, member: &str, role: Role) -> String {
        sign_in(&self.pool, &self.app, &self.workspace, member, role).await
    }

    async fn control(&self, operator: &str, member: &str) -> String {
        let (status, control) = call(
            &self.app,
            CONTROLS,
            Some(operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":member,"requestId":"control",
                "title":"Quarterly access review","objective":"Review who can reach production.",
                "scope":"Production","ownerMemberId":member,"applicability":"applicable",
                "nextReviewOn":"2030-03-01"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{control}");
        control["control"]["id"].as_str().unwrap().to_owned()
    }

    fn ask(&self, member: &str, request_id: &str, assignee: &str) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request_id,"expectedRevision":1,
            "assigneeMemberId":assignee,"prompt":"Upload the March access review export.","dueOn":"2030-01-02"})
    }

    fn submit(&self, member: &str, request_id: &str, submission: Value) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request_id,"submission":submission})
    }

    async fn upload(&self, path: &str, cookie: &str, bytes: &[u8]) -> (StatusCode, Value) {
        let response = self
            .app
            .clone()
            .oneshot(
                Request::post(path)
                    .header(header::ORIGIN, ORIGIN)
                    .header(header::COOKIE, cookie)
                    .header(header::CONTENT_TYPE, "application/pdf")
                    .body(Body::from(bytes.to_vec()))
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = response.status();
        let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
        (status, serde_json::from_slice(&bytes).unwrap())
    }
}

fn open_work(work: &Value) -> Vec<String> {
    [
        "overdue", "dueToday", "dueSoon", "upcoming", "waiting", "noDate",
    ]
    .into_iter()
    .flat_map(|group| work["groups"][group]["items"].as_array().unwrap().clone())
    .filter(|item| item["kind"] == "evidence_request")
    .map(|item| item["id"].as_str().unwrap().to_owned())
    .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_request_whose_assignee_left_is_flagged_and_reassigned_with_a_reason() {
    let fixture = Fixture::new().await;
    let operator = fixture.member("operator", Role::Operator).await;
    let _ = fixture.member("engineer", Role::Participant).await;
    let successor = fixture.member("successor", Role::Participant).await;
    let tester = fixture.member("tester", Role::Tester).await;
    let foreign = sign_in(
        &fixture.pool,
        &fixture.app,
        &access::random_token().unwrap(),
        "operator",
        Role::Operator,
    )
    .await;
    let control = fixture.control(&operator, "operator").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let (status, asked) = call(
        &fixture.app,
        &requests,
        Some(&operator),
        Some(fixture.ask("operator", "engineer", "engineer")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let request = asked["request"]["id"].as_str().unwrap().to_owned();
    crate::members::codes::revoke(&fixture.pool, &fixture.workspace, "engineer")
        .await
        .unwrap();

    let (_, list) = call(&fixture.app, &requests, Some(&operator), None).await;
    assert_eq!(list["requests"][0]["assigneeActive"], false);
    let (status, attention) = call(
        &fixture.app,
        "/api/workspace/readiness/needs-attention",
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{attention}");
    let flagged = attention["groups"]["missingOwners"]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["recordKind"] == "evidence_request")
        .cloned()
        .unwrap();
    assert_eq!(flagged["id"], json!(request));
    assert_eq!(flagged["controlId"], json!(control));

    let reassign = format!("{requests}/{request}/reassign");
    let body = |request_id: &str, assignee: &str, reason: &str| {
        json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":request_id,
            "assigneeMemberId":assignee,"reason":reason})
    };
    assert_eq!(
        call(
            &fixture.app,
            &reassign,
            Some(&operator),
            Some(body("blank", "successor", "  "))
        )
        .await,
        (StatusCode::BAD_REQUEST, json!({"error":"invalid_request"}))
    );
    assert_eq!(
        call(
            &fixture.app,
            &reassign,
            Some(&operator),
            Some(body("tester", "tester", "Covers for Ana."))
        )
        .await,
        (
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"error":"evidence_request_assignee_role_not_allowed"})
        )
    );
    for (session, refused) in [
        (&successor, StatusCode::FORBIDDEN),
        (&tester, StatusCode::FORBIDDEN),
        (&foreign, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(
            call(
                &fixture.app,
                &reassign,
                Some(session),
                Some(body("move", "successor", "Covers for Ana."))
            )
            .await
            .0,
            refused
        );
    }
    // Someone who still sees an earlier assignee does not take the request from the current one.
    let mut stale = body("stale", "successor", "Covers for Ana.");
    stale["expectedAssigneeMemberId"] = json!("operator");
    assert_eq!(
        call(&fixture.app, &reassign, Some(&operator), Some(stale)).await,
        (StatusCode::CONFLICT, json!({"error":"revision_changed"}))
    );
    let mut moved = body("move", "successor", "Ana left the company.");
    moved["expectedAssigneeMemberId"] = json!("engineer");
    let (status, reassigned) = call(
        &fixture.app,
        &reassign,
        Some(&operator),
        Some(moved.clone()),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reassigned}");
    assert_eq!(reassigned["request"]["assigneeMemberId"], "successor");
    assert_eq!(reassigned["request"]["assigneeActive"], true);
    let entry = &reassigned["request"]["reassignments"][0];
    assert_eq!(entry["from"]["id"], "engineer");
    assert_eq!(entry["reason"], "Ana left the company.");
    let (status, retried) = call(&fixture.app, &reassign, Some(&operator), Some(moved)).await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    assert_eq!(
        retried["request"]["reassignments"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    let recorded: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM access_events
         WHERE workspace_id=$1 AND kind='control_evidence_request_reassigned' AND control_id=$2::bigint",
    )
    .bind(&fixture.workspace)
    .bind(&control)
    .fetch_one(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(recorded, 1);
    let (_, work) = call(&fixture.app, "/api/my-work", Some(&successor), None).await;
    assert_eq!(open_work(&work), vec![request]);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_participant_uploads_only_for_an_open_request_of_their_own_and_submits_only_its_files() {
    let fixture = Fixture::new().await;
    let operator = fixture.member("operator", Role::Operator).await;
    let engineer = fixture.member("engineer", Role::Participant).await;
    let _ = fixture.member("office", Role::Participant).await;
    let control = fixture.control(&operator, "operator").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let mut ids = Vec::new();
    for (key, assignee) in [
        ("first", "engineer"),
        ("second", "engineer"),
        ("office", "office"),
    ] {
        let (status, asked) = call(
            &fixture.app,
            &requests,
            Some(&operator),
            Some(fixture.ask("operator", key, assignee)),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        ids.push(asked["request"]["id"].as_str().unwrap().to_owned());
    }
    let bytes = b"%PDF-1.7 synthetic visitor log";
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let query = format!(
        "workspaceId={}&memberId=engineer&requestId=file&title=Visitor%20log\
         &classification=internal&fileName=visitors.pdf&sha256={sha256}",
        fixture.workspace
    );

    // Outside a request of their own, a participant creates no document.
    let (status, _) = fixture
        .upload(
            &format!("/api/documents?{query}&ownerMemberId=operator"),
            &engineer,
            bytes,
        )
        .await;
    assert_eq!(status, StatusCode::FORBIDDEN);
    assert_eq!(
        fixture
            .upload(
                &format!("{requests}/{}/documents?{query}", ids[2]),
                &engineer,
                bytes
            )
            .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );

    // The same client key on two requests stores one document for each request.
    let mut uploaded = Vec::new();
    for id in &ids[..2] {
        let (status, body) = fixture
            .upload(
                &format!("{requests}/{id}/documents?{query}"),
                &engineer,
                bytes,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        uploaded.push(body["document"]["id"].clone());
    }
    assert_ne!(uploaded[0], uploaded[1]);

    // A file uploaded for one request is not submitted for another.
    let document = |id: &Value| json!({"kind":"document","title":"Visitor log","documentId":id,"version":1,"evidenceOn":"2026-03-15"});
    assert_eq!(
        call(
            &fixture.app,
            &format!("{requests}/{}/submit", ids[1]),
            Some(&engineer),
            Some(fixture.submit("engineer", "crossed", document(&uploaded[0])))
        )
        .await,
        (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
    );
    let (status, own) = call(
        &fixture.app,
        &format!("{requests}/{}/submit", ids[1]),
        Some(&engineer),
        Some(fixture.submit("engineer", "own", document(&uploaded[1]))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{own}");

    // The document's own page says what it is evidence for as the control does. A submission is
    // evidence once it is accepted, and the answer names no request, prompt or member.
    let uses = async || {
        let id = uploaded[1].as_str().unwrap();
        let path = format!("/api/documents/{id}/uses");
        let (status, body) = call(&fixture.app, &path, Some(&operator), None).await;
        assert_eq!(status, StatusCode::OK, "{body}");
        let uses = body["uses"].as_array().unwrap().clone();
        let text = body["uses"].to_string();
        assert!(!text.contains("March access review export") && !text.contains("engineer"));
        uses.into_iter()
            .map(|found| (found["itemName"].clone(), found["state"].clone()))
            .collect::<Vec<_>>()
    };
    let write = async |path: String, request_id: &str, mut body: Value| {
        body["workspaceId"] = json!(fixture.workspace);
        body["memberId"] = json!("operator");
        body["requestId"] = json!(request_id);
        let (status, answer) = call(&fixture.app, &path, Some(&operator), Some(body)).await;
        assert_eq!(status, StatusCode::CREATED, "{answer}");
        answer
    };
    let on_control = |state: &str| (Value::Null, json!(state));
    assert_eq!(uses().await, [on_control("awaiting_review")]);
    write(
        format!("{requests}/{}/review", ids[1]),
        "accept",
        json!({"attempt":1,"review":{"kind":"accepted","reason":"Complete."}}),
    )
    .await;
    assert_eq!(uses().await, [on_control("current")]);
    write(
        format!("{CONTROLS}/{control}/revisions"),
        "schedule",
        json!({"expectedRevision":1,"title":"Quarterly access review",
            "objective":"Review who can reach production.","scope":"Production",
            "ownerMemberId":"operator","applicability":"applicable","nextReviewOn":"2030-03-01",
            "evidenceCadence":"periodic_manual","evidenceInterval":"quarterly"}),
    )
    .await;
    assert_eq!(uses().await, [on_control("earlier_revision")]);

    // A pin on the control itself stays a use beside an item that holds the document, and counts
    // only for the quarter it covers.
    let pins = format!("{CONTROLS}/{control}/document-pins");
    let pin = |evidence_on: Value| json!({"expectedRevision":2,"documentId":uploaded[1],"version":1,"evidenceOn":evidence_on});
    write(pins.clone(), "old-pin", pin(json!("2026-03-15"))).await;
    assert_eq!(uses().await, [on_control("stale")]);
    let items = format!("{CONTROLS}/{control}/evidence-items");
    let today = chrono::Utc::now().date_naive();
    let days_ago = |days: u64| today - chrono::Days::new(days);
    let item = async |name: &str, cadence: &str, interval: Value| {
        let body = json!({"name":name,"description":"Who visited.","type":"record",
            "cadence":cadence,"interval":interval,"providingRole":"Office",
            "need":"suggested","requiredWhen":null,"rule":null});
        let created = write(items.clone(), cadence, body).await;
        format!(
            "{items}/{}/documents",
            created["item"]["id"].as_str().unwrap()
        )
    };
    let link = |document: &Value, on: chrono::NaiveDate| json!({"documentId":document,"version":1,"evidenceOn":on});
    let log = item("Visitor log", "when_it_happens", Value::Null).await;
    write(log, "link", link(&uploaded[1], today)).await;
    let on_item = (json!("Visitor log"), json!("current"));
    let used = uses().await;
    assert_eq!((used.len(), &used[0]), (2, &on_item));
    write(pins, "new-pin", pin(json!(today))).await;
    assert_eq!(uses().await, [on_item.clone(), on_control("current")]);

    // Newer evidence counts today only while it is not late itself.
    let review = item("Visitor review", "periodic", json!("quarterly")).await;
    write(review.clone(), "first", link(&uploaded[1], days_ago(400))).await;
    write(review.clone(), "second", link(&uploaded[0], days_ago(300))).await;
    let late = (json!("Visitor review"), json!("stale"));
    assert_eq!(uses().await, [on_item.clone(), late, on_control("current")]);
    write(review, "third", link(&uploaded[0], today)).await;
    let followed = (json!("Visitor review"), json!("other_evidence"));
    assert_eq!(uses().await, [on_item, followed, on_control("current")]);

    // A pin whose file was deleted counts for nothing and stays listed.
    sqlx::query(
        "UPDATE evidence_document_versions SET tombstoned_at = statement_timestamp()
         WHERE workspace_id = $1 AND document_id = $2::bigint",
    )
    .bind(&fixture.workspace)
    .bind(uploaded[1].as_str().unwrap())
    .execute(&fixture.pool)
    .await
    .unwrap();
    let lost = |name: Value| (name, json!("file_deleted"));
    assert_eq!(
        uses().await,
        [
            lost(json!("Visitor log")),
            lost(json!("Visitor review")),
            lost(Value::Null)
        ]
    );
}
