use std::{fs, os::unix::fs::PermissionsExt};

use chrono::NaiveDate;
use sha2::{Digest as _, Sha256};

use super::*;
use crate::evidence_store::EvidenceStore;

const ENGAGEMENTS: &str = "/api/audit-engagements";

struct Fixture {
    pool: PgPool,
    app: Router,
    workspace: String,
    _store: tempfile::TempDir,
}

impl Fixture {
    async fn new() -> Self {
        let pool = PgPool::connect(
            &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
        )
        .await
        .unwrap();
        sqlx::migrate!().run(&pool).await.unwrap();
        let root = tempfile::tempdir().unwrap();
        fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let store = EvidenceStore::open(root.path().to_path_buf()).unwrap();
        let app = crate::handoff_package::tests::signed_app(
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
        sqlx::query_scalar(&format!("SELECT {TODAY_UTC}"))
            .fetch_one(&self.pool)
            .await
            .unwrap()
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

    fn review(&self, member: &str, request_id: &str, evidence: &Value, review: Value) -> Value {
        json!({"workspaceId":self.workspace,"memberId":member,"requestId":request_id,
            "manualEvidenceId":evidence["request"]["submission"]["evidence"]["id"],"review":review})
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
    ["overdue", "dueSoon", "upcoming", "waiting", "noDate"]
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
    for path in [
        format!("{requests}/{other}"),
        requests.clone(),
        format!("{CONTROLS}/{control}"),
        format!("{CONTROLS}/{control}/manual-evidence"),
    ] {
        assert_eq!(
            call(&fixture.app, &path, Some(&engineer), None).await,
            hidden,
            "{path}"
        );
    }
    assert_eq!(
        call(&fixture.app, &detail, Some(&foreign), None).await,
        hidden
    );

    // The participant uploads the file to private storage and submits that version.
    let bytes = b"%PDF-1.7 synthetic March access review export";
    let sha256 = format!("sha256:{:x}", Sha256::digest(bytes));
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
    for (member, session) in [("tester", &tester), ("operator", &foreign)] {
        assert_eq!(
            fixture
                .upload(&upload_path(member, "refused", &request), session, bytes)
                .await,
            hidden,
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

    // Evidence about a day, or a declared period, that has not ended by the upload is refused.
    let tomorrow = fixture.today().await.succ_opt().unwrap().to_string();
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
    access::revoke(&fixture.pool, &fixture.workspace, "engineer")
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
    for session in [&successor, &tester, &foreign] {
        assert_eq!(
            call(
                &fixture.app,
                &reassign,
                Some(session),
                Some(body("move", "successor", "Covers for Ana."))
            )
            .await,
            (StatusCode::NOT_FOUND, json!({"error":"not_found"}))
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
