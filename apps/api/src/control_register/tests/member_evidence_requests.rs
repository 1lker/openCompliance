use open_compliance_core::canonical_json::hex_lower;
use std::{fs, os::unix::fs::PermissionsExt};

use chrono::{DateTime, NaiveDate, Utc};
use sha2::{Digest as _, Sha256};

use super::*;
use crate::{
    control_register::manual_evidence::{dated_by_upload, latest_date_in_effect},
    evidence_store::EvidenceStore,
};

const ENGAGEMENTS: &str = "/api/audit-engagements";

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

    async fn today(&self) -> NaiveDate {
        sqlx::query_scalar(sqlx::AssertSqlSafe(format!("SELECT {TODAY_UTC}")))
            .fetch_one(&self.pool)
            .await
            .unwrap()
    }

    /// The latest calendar date that has begun anywhere, on the database clock.
    async fn latest_date(&self) -> NaiveDate {
        let now: DateTime<Utc> = sqlx::query_scalar("SELECT statement_timestamp()")
            .fetch_one(&self.pool)
            .await
            .unwrap();
        latest_date_in_effect(now)
    }

    /// The control's manual evidence as an operator lists it.
    async fn control_evidence(&self, operator: &str, control: &str) -> Vec<Value> {
        let (status, listed) = call(
            &self.app,
            &format!("{CONTROLS}/{control}/manual-evidence"),
            Some(operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{listed}");
        listed["evidence"].as_array().unwrap().clone()
    }

    /// A scope entry the control is linked to, for readiness reads.
    async fn scope(&self, operator: &str, member: &str, control: &str) -> String {
        let (status, scope) = call(
            &self.app,
            "/api/program/scope",
            Some(operator),
            Some(
                json!({"workspaceId":self.workspace,"memberId":member,"requestId":"scope",
                "kind":"system","name":"Production","description":"Production systems"}),
            ),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{scope}");
        let scope = scope["entry"]["id"].as_str().unwrap().to_owned();
        sqlx::query(
            "INSERT INTO control_scope_links
                (workspace_id,control_id,control_revision,scope_entry_id,linked_by_member_id)
             VALUES ($1,$2::bigint,1,$3::bigint,$4)",
        )
        .bind(&self.workspace)
        .bind(control)
        .bind(&scope)
        .bind(member)
        .execute(&self.pool)
        .await
        .unwrap();
        scope
    }

    /// Whether scoped readiness counts current manual evidence on the control.
    async fn has_current_manual_evidence(
        &self,
        operator: &str,
        scope: &str,
        control: &str,
    ) -> bool {
        let (status, page) = call(
            &self.app,
            &format!("/api/workspace/readiness/control-evidence?scopeEntryId={scope}"),
            Some(operator),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{page}");
        let row = page["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"] == control)
            .cloned()
            .unwrap();
        row["hasCurrentManualEvidence"].as_bool().unwrap()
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

    fn review(&self, member: &str, request_id: &str, submitted: &Value, review: Value) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request_id,
            "attempt":submitted["request"]["submission"]["attempt"],"review":review})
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

    async fn submissions(&self, request: &str) -> i64 {
        sqlx::query_scalar(
            "SELECT count(*) FROM control_evidence_request_submissions
             WHERE workspace_id=$1 AND evidence_request_id=$2::bigint",
        )
        .bind(&self.workspace)
        .bind(request)
        .fetch_one(&self.pool)
        .await
        .unwrap()
    }
}

fn record(title: &str, evidence_on: &str) -> Value {
    json!({"kind":"record","title":title,"documentReference":"access-review-export",
        "documentDigest":format!("sha256:{}","b".repeat(64)),"evidenceOn":evidence_on})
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
async fn a_participant_answers_their_own_request_with_a_file_and_a_second_operator_accepts_it() {
    let fixture = Fixture::new().await;
    let operator = fixture.member("operator", Role::Operator).await;
    let second = fixture.member("second", Role::Operator).await;
    let engineer = fixture.member("engineer", Role::Participant).await;
    let office = fixture.member("office", Role::Participant).await;
    let tester = fixture.member("tester", Role::Tester).await;
    let _ = fixture.member("auditor", Role::Reviewer).await;
    let foreign = sign_in(
        &fixture.pool,
        &fixture.app,
        &access::random_token().unwrap(),
        "operator",
        Role::Operator,
    )
    .await;
    let (status, hook) = call(
        &crate::api_tokens::tests::webhook_app(&fixture.pool),
        "/api/notifications/destinations",
        Some(&operator),
        Some(
            json!({"name":"Evidence","kind":"webhook","url":"https://hooks.example/evidence",
            "events":[],"recordEvents":["evidence.submitted","evidence.decided"]}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{hook}");
    let control = fixture.control(&operator, "operator").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    let refused_role = (
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({"error":"evidence_request_assignee_role_not_allowed"}),
    );

    // Testers and audit reviewers are never asked for evidence; a stranger is not found.
    for assignee in ["tester", "auditor"] {
        assert_eq!(
            call(
                &fixture.app,
                &requests,
                Some(&operator),
                Some(fixture.ask("operator", assignee, assignee))
            )
            .await,
            refused_role
        );
    }
    assert_eq!(
        call(
            &fixture.app,
            &requests,
            Some(&operator),
            Some(fixture.ask("operator", "stranger", "stranger"))
        )
        .await,
        hidden
    );
    let (status, asked) = call(
        &fixture.app,
        &requests,
        Some(&operator),
        Some(fixture.ask("operator", "engineer", "engineer")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    assert_eq!(asked["request"]["assigneeActive"], true);
    let request = asked["request"]["id"].as_str().unwrap().to_owned();
    let (status, other) = call(
        &fixture.app,
        &requests,
        Some(&operator),
        Some(fixture.ask("operator", "office", "office")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{other}");
    let other = other["request"]["id"].as_str().unwrap().to_owned();
    let detail = format!("{requests}/{request}");

    // The participant finds the request on their start screen and opens only that request.
    let (status, work) = call(&fixture.app, "/api/my-work", Some(&engineer), None).await;
    assert_eq!(status, StatusCode::OK, "{work}");
    assert_eq!(open_work(&work), vec![request.clone()]);
    let (status, own) = call(&fixture.app, &detail, Some(&engineer), None).await;
    assert_eq!(status, StatusCode::OK, "{own}");
    assert_eq!(own["request"]["controlTitle"], "Quarterly access review");
    assert_eq!(own["request"]["dueOn"], "2030-01-02");
    assert!(own["request"]["requestedBy"].get("active").is_none());
    let wrong_role = (StatusCode::FORBIDDEN, json!({"error":"role_not_allowed"}));
    for (path, refused) in [
        (format!("{requests}/{other}"), &hidden),
        (requests.clone(), &wrong_role),
        (format!("{CONTROLS}/{control}"), &hidden),
        (format!("{CONTROLS}/{control}/manual-evidence"), &wrong_role),
    ] {
        assert_eq!(
            call(&fixture.app, &path, Some(&engineer), None).await,
            *refused,
            "{path}"
        );
    }
    assert_eq!(
        call(&fixture.app, &detail, Some(&foreign), None).await,
        hidden
    );

    // The participant uploads the file to private storage and submits that version.
    let bytes = b"%PDF-1.7 synthetic March access review export";
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let upload_path = |member: &str, request_id: &str, target: &str| {
        format!(
            "{requests}/{target}/documents?workspaceId={}&memberId={member}&requestId={request_id}\
             &title=March%20access%20review&classification=confidential\
             &fileName=access%20review.pdf&sha256={sha256}",
            fixture.workspace
        )
    };
    assert_eq!(
        fixture
            .upload(&upload_path("office", "steal", &request), &office, bytes)
            .await,
        hidden
    );
    for (member, session, refused) in [
        ("tester", &tester, &wrong_role),
        ("operator", &foreign, &hidden),
    ] {
        assert_eq!(
            fixture
                .upload(&upload_path(member, "refused", &request), session, bytes)
                .await,
            *refused,
            "{member}"
        );
    }
    let (status, uploaded) = fixture
        .upload(&upload_path("engineer", "file", &request), &engineer, bytes)
        .await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let document = json!({"kind":"document","title":"March access review",
        "documentId":uploaded["document"]["id"],"version":uploaded["version"]["version"],
        "evidenceOn":"2026-03-15"});
    let first = fixture.submit("engineer", "first", document.clone());
    let submit = format!("{detail}/submit");
    assert_eq!(
        call(
            &fixture.app,
            &format!("{requests}/{other}/submit"),
            Some(&engineer),
            Some(first.clone())
        )
        .await,
        hidden
    );
    let (status, submitted) =
        call(&fixture.app, &submit, Some(&engineer), Some(first.clone())).await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let receipt = &submitted["request"]["submission"];
    assert_eq!(receipt["attempt"], 1);
    assert_eq!(receipt["evidence"]["evidenceOn"], "2026-03-15");
    assert_eq!(receipt["document"]["digest"], json!(sha256));
    let uploaded_on = receipt["evidence"]["recordedAt"].as_str().unwrap()[..10].to_owned();
    assert_eq!(uploaded_on, fixture.today().await.to_string());
    // An exact retry answers with the original submission and records nothing new.
    let (status, retried) = call(&fixture.app, &submit, Some(&engineer), Some(first)).await;
    assert_eq!(status, StatusCode::OK, "{retried}");
    assert_eq!(retried["request"]["submission"], *receipt);
    assert_eq!(fixture.submissions(&request).await, 1);
    // Until a reviewer accepts it, the submission is not the control's evidence.
    assert!(receipt["manualEvidenceId"].is_null());
    assert!(
        fixture
            .control_evidence(&operator, &control)
            .await
            .is_empty()
    );

    // Evidence about a day, or a declared period, that has not begun anywhere by the upload is
    // refused.
    let tomorrow = fixture.latest_date().await.succ_opt().unwrap().to_string();
    let after_upload = (
        StatusCode::UNPROCESSABLE_ENTITY,
        json!({"error":"evidence_date_after_upload"}),
    );
    let other_submit = format!("{requests}/{other}/submit");
    assert_eq!(
        call(
            &fixture.app,
            &other_submit,
            Some(&office),
            Some(fixture.submit("office", "future", record("Visitor log", &tomorrow)))
        )
        .await,
        after_upload
    );
    let mut period = record("Visitor log", &fixture.today().await.to_string());
    period["coversFrom"] = json!("2026-03-01");
    period["coversTo"] = json!(tomorrow);
    assert_eq!(
        call(
            &fixture.app,
            &other_submit,
            Some(&office),
            Some(fixture.submit("office", "period", period))
        )
        .await,
        after_upload
    );
    assert_eq!(fixture.submissions(&other).await, 0);
    // The latest date that has begun anywhere is a member's own today, wherever they are.
    let (status, latest) = call(
        &fixture.app,
        &other_submit,
        Some(&office),
        Some(fixture.submit(
            "office",
            "latest",
            record("Visitor log", &fixture.latest_date().await.to_string()),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{latest}");

    // A return sends the request back with the reason and keeps the first submission.
    let review = format!("{detail}/review");
    let (status, returned) = call(
        &fixture.app,
        &review,
        Some(&second),
        Some(fixture.review(
            "second",
            "return",
            &submitted,
            json!({"kind":"returned","reason":"The export misses the admin group."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{returned}");
    assert_eq!(returned["request"]["status"], "returned");
    let (_, work) = call(&fixture.app, "/api/my-work", Some(&engineer), None).await;
    assert_eq!(open_work(&work), vec![request.clone()]);
    let (status, resubmitted) = call(
        &fixture.app,
        &submit,
        Some(&engineer),
        Some(fixture.submit(
            "engineer",
            "second",
            record("March access review, complete", "2026-03-20"),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{resubmitted}");
    let history = resubmitted["request"]["history"].as_array().unwrap();
    assert_eq!(history.len(), 1);
    assert_eq!(history[0]["submission"], *receipt);
    assert_eq!(history[0]["review"]["decision"], "returned");
    assert_eq!(history[0]["review"]["reviewedByMemberId"], "second");
    assert_eq!(resubmitted["request"]["submission"]["attempt"], 2);
    assert_eq!(fixture.submissions(&request).await, 2);
    assert!(
        fixture
            .control_evidence(&operator, &control)
            .await
            .is_empty()
    );

    // A second operator accepts; the control shows both dates and the independent reviewer.
    let (status, accepted) = call(
        &fixture.app,
        &review,
        Some(&second),
        Some(fixture.review(
            "second",
            "accept",
            &resubmitted,
            json!({"kind":"accepted","reason":"Complete export."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    assert_eq!(accepted["request"]["review"]["independent"], true);
    // Each attempt's submission and decision is its own delivery, in order; the exact retry
    // queued nothing.
    let deliveries: Vec<(String, i64)> = sqlx::query_as(
        "SELECT event, (message->>'version')::bigint FROM notification_deliveries
         WHERE workspace_id=$1 AND record_key=$2 ORDER BY id",
    )
    .bind(&fixture.workspace)
    .bind(format!("evidence:{request}"))
    .fetch_all(&fixture.pool)
    .await
    .unwrap();
    assert_eq!(
        deliveries,
        [
            ("evidence.submitted".to_owned(), 1),
            ("evidence.decided".to_owned(), 2),
            ("evidence.submitted".to_owned(), 3),
            ("evidence.decided".to_owned(), 4),
        ]
    );
    let (status, evidence) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/manual-evidence"),
        Some(&operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{evidence}");
    let current = &evidence["evidence"][0];
    assert_eq!(current["evidenceOn"], "2026-03-20");
    assert!(
        current["recordedAt"]
            .as_str()
            .unwrap()
            .starts_with(&uploaded_on)
    );
    assert_eq!(current["acceptance"]["independent"], true);
    assert_eq!(current["acceptance"]["reviewedBy"]["id"], "second");

    // Uploaded in December, the evidence counts for March by its evidence date.
    let (status, engagement) = call(
        &fixture.app,
        ENGAGEMENTS,
        Some(&operator),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":"march",
            "title":"March access","periodFrom":"2026-03-01","periodUntil":"2026-04-01",
            "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31","reviewerMemberId":"auditor",
            "selections":[],"manualEvidenceSelections":[{"controlId":control,"manualEvidenceId":current["id"]}]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_submitter_reviews_their_own_submission_only_when_no_other_operator_could() {
    let fixture = Fixture::new().await;
    let owner = fixture.member("owner", Role::Operator).await;
    let other = fixture.member("other", Role::Operator).await;
    let _ = fixture.member("engineer", Role::Participant).await;
    let control = fixture.control(&owner, "owner").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let (status, asked) = call(
        &fixture.app,
        &requests,
        Some(&owner),
        Some(fixture.ask("owner", "self", "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let detail = format!("{requests}/{}", asked["request"]["id"].as_str().unwrap());
    let (status, submitted) = call(
        &fixture.app,
        &format!("{detail}/submit"),
        Some(&owner),
        Some(fixture.submit("owner", "own", record("Backup restore test", "2026-03-10"))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let accept = json!({"kind":"accepted","reason":"Restore succeeded."});
    assert_eq!(
        call(
            &fixture.app,
            &format!("{detail}/review"),
            Some(&owner),
            Some(fixture.review("owner", "self-accept", &submitted, accept.clone()))
        )
        .await,
        (
            StatusCode::FORBIDDEN,
            json!({"error":"evidence_review_not_independent"})
        )
    );
    let (status, reviewed) = call(
        &fixture.app,
        &format!("{detail}/review"),
        Some(&other),
        Some(fixture.review("other", "accept", &submitted, accept.clone())),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["request"]["review"]["independent"], true);
    // Accepting with a follow-up request is an acceptance too, by an independent reviewer here.
    let follow_up = |member: &str| {
        json!({"kind":"follow_up_requested","reason":"Accepted; confirm the next batch.",
            "followUp":{"assigneeMemberId":member,"prompt":"Confirm the next batch.","dueOn":"2030-02-02"}})
    };
    let followed = accepted_with_follow_up(
        &fixture,
        &owner,
        "owner",
        &other,
        "other",
        &control,
        follow_up("owner"),
    )
    .await;
    assert_eq!(followed["acceptance"]["independent"], true);
    assert_eq!(followed["acceptance"]["reviewedBy"]["id"], "other");

    // In a workspace with one operator, the submitter accepts and the record says no
    // independent reviewer, in the control view and in the audit handoff.
    let solo = Fixture::new().await;
    let operator = solo.member("solo", Role::Operator).await;
    let _ = solo.member("engineer", Role::Participant).await;
    let auditor = solo.member("auditor", Role::Reviewer).await;
    let control = solo.control(&operator, "solo").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let (_, asked) = call(
        &solo.app,
        &requests,
        Some(&operator),
        Some(solo.ask("solo", "self", "solo")),
    )
    .await;
    let detail = format!("{requests}/{}", asked["request"]["id"].as_str().unwrap());
    let (_, submitted) = call(
        &solo.app,
        &format!("{detail}/submit"),
        Some(&operator),
        Some(solo.submit("solo", "own", record("Backup restore test", "2026-03-10"))),
    )
    .await;
    let (status, reviewed) = call(
        &solo.app,
        &format!("{detail}/review"),
        Some(&operator),
        Some(solo.review("solo", "self-accept", &submitted, accept)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["request"]["review"]["independent"], false);
    let (_, evidence) = call(
        &solo.app,
        &format!("{CONTROLS}/{control}/manual-evidence"),
        Some(&operator),
        None,
    )
    .await;
    let record = &evidence["evidence"][0];
    assert_eq!(record["acceptance"]["independent"], false);
    let followed = accepted_with_follow_up(
        &solo,
        &operator,
        "solo",
        &operator,
        "solo",
        &control,
        follow_up("solo"),
    )
    .await;
    assert_eq!(followed["acceptance"]["independent"], false);
    assert_eq!(followed["acceptance"]["reviewedBy"]["id"], "solo");
    let (status, engagement) = call(
        &solo.app,
        ENGAGEMENTS,
        Some(&operator),
        Some(json!({"workspaceId":solo.workspace,"memberId":"solo","requestId":"march",
            "title":"March backups","periodFrom":"2026-03-01","periodUntil":"2026-04-01",
            "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31","reviewerMemberId":"auditor",
            "selections":[],"manualEvidenceSelections":[{"controlId":control,"manualEvidenceId":record["id"]}]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let base = format!("{ENGAGEMENTS}/{}", engagement["id"].as_str().unwrap());
    let (status, released) = call(
        &solo.app,
        &format!("{base}/release"),
        Some(&operator),
        Some(json!({"workspaceId":solo.workspace,"memberId":"solo"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (status, handoff) = call(
        &solo.app,
        &format!("{base}/export"),
        Some(&auditor),
        Some(json!({"workspaceId":solo.workspace,"memberId":"auditor"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    let exported = &handoff["manualEvidence"][0]["evidence"];
    assert_eq!(exported["evidenceOn"], "2026-03-10");
    assert_eq!(exported["recordedAt"], record["recordedAt"]);
    assert_eq!(exported["acceptance"]["independent"], false);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_lone_compliance_manager_reviews_their_own_submission_beside_members_who_cannot_review() {
    let fixture = Fixture::new().await;
    let manager = fixture.member("alice", Role::Operator).await;
    for (member, preset) in [
        ("bob", "contributor"),
        ("omar", "control_owner"),
        ("ada", "administrator"),
    ] {
        fixture.member(member, Role::Operator).await;
        sqlx::query(
            "UPDATE workspace_members SET presets = ARRAY[$3::member_preset]
             WHERE workspace_id = $1 AND member_id = $2",
        )
        .bind(&fixture.workspace)
        .bind(member)
        .bind(preset)
        .execute(&fixture.pool)
        .await
        .unwrap();
    }
    let control = fixture.control(&manager, "alice").await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let (status, asked) = call(
        &fixture.app,
        &requests,
        Some(&manager),
        Some(fixture.ask("alice", "self", "alice")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let detail = format!("{requests}/{}", asked["request"]["id"].as_str().unwrap());
    let (status, submitted) = call(
        &fixture.app,
        &format!("{detail}/submit"),
        Some(&manager),
        Some(fixture.submit("alice", "own", record("Backup restore test", "2026-03-10"))),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    // No one else may review it, so the manager does, and the review says it is not independent.
    let (status, reviewed) = call(
        &fixture.app,
        &format!("{detail}/review"),
        Some(&manager),
        Some(fixture.review(
            "alice",
            "self-accept",
            &submitted,
            json!({"kind":"accepted","reason":"Restore succeeded."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(reviewed["request"]["review"]["independent"], false);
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
    let moved = body("move", "successor", "Ana left the company.");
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

/// Asks `submitter` for evidence, has them submit, and has `reviewer` accept it with a follow-up
/// request. Returns the control evidence the acceptance recorded.
async fn accepted_with_follow_up(
    fixture: &Fixture,
    submitter_session: &str,
    submitter: &str,
    reviewer_session: &str,
    reviewer: &str,
    control: &str,
    review: Value,
) -> Value {
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let (status, asked) = call(
        &fixture.app,
        &requests,
        Some(reviewer_session),
        Some(fixture.ask(reviewer, "follow-up-parent", submitter)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{asked}");
    let detail = format!("{requests}/{}", asked["request"]["id"].as_str().unwrap());
    let (status, submitted) = call(
        &fixture.app,
        &format!("{detail}/submit"),
        Some(submitter_session),
        Some(fixture.submit(
            submitter,
            "follow-up-parent",
            record("Backup restore batch", "2026-03-12"),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{submitted}");
    let (status, reviewed) = call(
        &fixture.app,
        &format!("{detail}/review"),
        Some(reviewer_session),
        Some(fixture.review(reviewer, "follow-up", &submitted, review)),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{reviewed}");
    assert_eq!(
        reviewed["request"]["review"]["decision"],
        "follow_up_requested"
    );
    let evidence = reviewed["request"]["review"]["manualEvidenceId"].clone();
    assert_eq!(
        reviewed["request"]["submission"]["manualEvidenceId"],
        evidence
    );
    fixture
        .control_evidence(reviewer_session, control)
        .await
        .into_iter()
        .find(|row| row["id"] == evidence)
        .unwrap()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn only_an_accepted_submission_becomes_control_evidence_with_its_file() {
    let fixture = Fixture::new().await;
    let operator = fixture.member("operator", Role::Operator).await;
    let second = fixture.member("second", Role::Operator).await;
    let engineer = fixture.member("engineer", Role::Participant).await;
    let auditor = fixture.member("auditor", Role::Reviewer).await;
    let control = fixture.control(&operator, "operator").await;
    let scope = fixture.scope(&operator, "operator", &control).await;
    let requests = format!("{CONTROLS}/{control}/evidence-requests");
    let mut details = Vec::new();
    for key in ["rejected", "accepted"] {
        let (status, asked) = call(
            &fixture.app,
            &requests,
            Some(&operator),
            Some(fixture.ask("operator", key, "engineer")),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{asked}");
        details.push(format!(
            "{requests}/{}",
            asked["request"]["id"].as_str().unwrap()
        ));
    }
    let bytes = b"%PDF-1.7 synthetic March firewall review";
    let sha256 = format!("sha256:{}", hex_lower(Sha256::digest(bytes)));
    let mut submitted = Vec::new();
    for (detail, key) in details.iter().zip(["rejected", "accepted"]) {
        let (status, uploaded) = fixture
            .upload(
                &format!(
                    "{detail}/documents?workspaceId={}&memberId=engineer&requestId={key}\
                     &title=Firewall%20review&classification=internal&fileName=firewall.pdf&sha256={sha256}",
                    fixture.workspace
                ),
                &engineer,
                bytes,
            )
            .await;
        assert_eq!(status, StatusCode::CREATED, "{uploaded}");
        let (status, body) = call(
            &fixture.app,
            &format!("{detail}/submit"),
            Some(&engineer),
            Some(fixture.submit(
                "engineer",
                key,
                json!({"kind":"document","title":"Firewall review",
                "documentId":uploaded["document"]["id"],"version":uploaded["version"]["version"],
                "evidenceOn":"2026-03-15"}),
            )),
        )
        .await;
        assert_eq!(status, StatusCode::CREATED, "{body}");
        assert_eq!(
            body["request"]["submission"]["document"]["fileName"],
            "firewall.pdf"
        );
        submitted.push(body);
    }

    // Waiting for review, neither submission is evidence anywhere.
    let (reader, session, target, entry) = (&fixture, &operator, &control, &scope);
    let unaccepted = move |label: &'static str| async move {
        assert!(
            reader.control_evidence(session, target).await.is_empty(),
            "{label}"
        );
        assert!(
            !reader
                .has_current_manual_evidence(session, entry, target)
                .await,
            "{label}"
        );
    };
    unaccepted("pending").await;
    let (status, rejected) = call(
        &fixture.app,
        &format!("{}/review", details[0]),
        Some(&second),
        Some(fixture.review(
            "second",
            "reject",
            &submitted[0],
            json!({"kind":"rejected","reason":"Wrong firewall."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{rejected}");
    assert!(rejected["request"]["review"]["manualEvidenceId"].is_null());
    assert!(rejected["request"]["submission"]["manualEvidenceId"].is_null());
    unaccepted("rejected").await;

    // Accepted, the submission is the control's evidence with its file, both dates and the reviewer.
    let (status, accepted) = call(
        &fixture.app,
        &format!("{}/review", details[1]),
        Some(&second),
        Some(fixture.review(
            "second",
            "accept",
            &submitted[1],
            json!({"kind":"accepted","reason":"Complete review."}),
        )),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{accepted}");
    let evidence = fixture.control_evidence(&operator, &control).await;
    assert_eq!(evidence.len(), 1);
    let current = &evidence[0];
    assert_eq!(
        current["id"],
        accepted["request"]["review"]["manualEvidenceId"]
    );
    assert_eq!(current["evidenceOn"], "2026-03-15");
    assert_eq!(
        current["recordedAt"],
        submitted[1]["request"]["submission"]["submittedAt"]
    );
    assert_eq!(current["submittedByMemberId"], "engineer");
    assert_eq!(current["acceptance"]["reviewedBy"]["id"], "second");
    assert_eq!(
        current["document"],
        submitted[1]["request"]["submission"]["document"]
    );
    assert!(
        fixture
            .has_current_manual_evidence(&operator, &scope, &control)
            .await
    );
    let download = format!(
        "/api/documents/{}/versions/{}/download",
        current["document"]["documentId"].as_str().unwrap(),
        current["document"]["version"]
    );
    for (session, expected) in [
        (&operator, StatusCode::OK),
        (&engineer, StatusCode::FORBIDDEN),
    ] {
        let response = fixture
            .app
            .clone()
            .oneshot(
                Request::get(&download)
                    .header(header::COOKIE, session)
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(response.status(), expected);
    }

    // Only the accepted record can be selected for the March engagement and handed off.
    let (status, engagement) = call(
        &fixture.app,
        ENGAGEMENTS,
        Some(&operator),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":"march",
            "title":"March firewall","periodFrom":"2026-03-01","periodUntil":"2026-04-01",
            "accessStartsOn":"2026-01-01","accessEndsOn":"2999-12-31","reviewerMemberId":"auditor",
            "selections":[],"manualEvidenceSelections":[{"controlId":control,"manualEvidenceId":current["id"]}]})),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{engagement}");
    let base = format!("{ENGAGEMENTS}/{}", engagement["id"].as_str().unwrap());
    let (status, released) = call(
        &fixture.app,
        &format!("{base}/release"),
        Some(&operator),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{released}");
    let (status, handoff) = call(
        &fixture.app,
        &format!("{base}/export"),
        Some(&auditor),
        Some(json!({"workspaceId":fixture.workspace,"memberId":"auditor"})),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{handoff}");
    let handed = handoff["manualEvidence"].as_array().unwrap();
    assert_eq!(handed.len(), 1);
    assert_eq!(handed[0]["evidence"]["id"], current["id"]);
    assert_eq!(
        handed[0]["evidence"]["document"]["fileName"],
        "firewall.pdf"
    );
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
}

#[test]
fn evidence_dated_on_a_members_own_today_is_never_after_the_upload() {
    let day = |text: &str| NaiveDate::parse_from_str(text, "%Y-%m-%d").unwrap();
    // 01:00 on 15 March at UTC+03 is 22:00 on 14 March in UTC.
    let uploaded_at = DateTime::parse_from_rfc3339("2026-03-14T22:00:00Z")
        .unwrap()
        .with_timezone(&Utc);
    assert!(dated_by_upload(uploaded_at, day("2026-03-15"), None).is_ok());
    assert!(dated_by_upload(uploaded_at, day("2026-03-01"), Some(day("2026-03-15"))).is_ok());
    // 16 March has not begun anywhere yet: UTC+14 is still on 15 March.
    for (evidence_on, declared_end) in [
        (day("2026-03-16"), None),
        (day("2026-03-15"), Some(day("2026-03-16"))),
    ] {
        let refused = dated_by_upload(uploaded_at, evidence_on, declared_end).unwrap_err();
        assert_eq!(refused.status(), StatusCode::UNPROCESSABLE_ENTITY);
    }
}
