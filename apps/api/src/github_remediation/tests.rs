use std::{fs, num::NonZeroU64, os::unix::fs::PermissionsExt, path::Path};

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::{Postgres, Transaction, types::Json};
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    evidence_store::EvidenceStore,
    github_approval::{Outcome, RULE_VERSION},
    github_schedule_store::{self as schedules, Scope},
    github_store,
    github_transport::{Capture, Repository},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const HISTORY: &str = "/api/remediations/github";

async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = if let Some(body) = body {
        Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string()))
    } else {
        Request::get(path).body(Body::empty())
    }
    .unwrap();
    let (mut parts, body) = request.into_parts();
    parts
        .headers
        .insert(header::COOKIE, cookie.parse().unwrap());
    let response = app
        .clone()
        .oneshot(Request::from_parts(parts, body))
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn sign_in(app: &Router, code: &str) -> String {
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code": code}).to_string()))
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

async fn fixture_check(
    tx: &mut Transaction<'_, Postgres>,
    store: &EvidenceStore,
    workspace: &str,
    repository_name: &str,
    number: u64,
    decision: Option<&str>,
    merged_at: &str,
) -> String {
    let head = "abcdef0123abcdef0123abcdef0123abcdef0123";
    let reviews: Vec<_> = decision
        .into_iter()
        .map(|submitted_at| json!({
            "state": "approved", "id": 31, "reviewerId": 2, "commitSha": head, "submittedAt": submitted_at,
        }))
        .collect();
    let snapshot = serde_json::from_value(json!({
        "authorId": 1, "mergedAt": merged_at, "headSha": head,
        "reviewsComplete": true, "dismissalHistoryComplete": true,
        "reviews": reviews, "dismissals": [],
    }))
    .unwrap();
    let capture = github_store::store_capture(
        tx,
        Some(store),
        workspace,
        &Repository {
            owner: "example",
            name: repository_name,
        },
        NonZeroU64::new(number).unwrap(),
        Capture {
            server: None,
            repository_id: NonZeroU64::new(51),
            snapshot,
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    assert_eq!(
        capture.outcome,
        if decision.is_some() {
            Outcome::Passed
        } else {
            Outcome::Failed
        }
    );
    capture.check_id
}

async fn fixture_run(
    tx: &mut Transaction<'_, Postgres>,
    workspace: &str,
    id: i64,
    lower: &str,
    upper: &str,
    outcome: &str,
    check: &str,
) {
    sqlx::query(
        "INSERT INTO github_scheduled_check_runs
             (workspace_id, id, installation_id, repository_id, due_at, window_from,
              recorded_at, rule_version, outcome, complete)
         VALUES ($1, $2, 2, 51, $4::text::timestamptz, $3::text::timestamptz,
                 $4::text::timestamptz + interval '1 minute', $5, $6::text::check_status, true)",
    )
    .bind(workspace)
    .bind(id)
    .bind(lower)
    .bind(upper)
    .bind(RULE_VERSION)
    .bind(outcome)
    .execute(&mut **tx)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO github_scheduled_check_run_checks (workspace_id, run_id, check_id)
         VALUES ($1, $2, $3)",
    )
    .bind(workspace)
    .bind(id)
    .bind(check)
    .execute(&mut **tx)
    .await
    .unwrap();
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn remediation_keeps_original_failure_and_accepts_later_passing_evidence() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let alice_code =
        crate::members::codes::issue_code(&pool, &workspace, "alice", Role::Operator, None)
            .await
            .unwrap();
    let bob_code =
        crate::members::codes::issue_code(&pool, &workspace, "bob", Role::Operator, None)
            .await
            .unwrap();
    sqlx::query(
        "INSERT INTO workspace_member_profiles (workspace_id, member_id, display_name)
         VALUES ($1, 'alice', 'Priya Shah')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    let mut tx = pool.begin().await.unwrap();
    schedules::configure(
        &mut tx,
        &workspace,
        Some(Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    let evidence_directory = tempfile::tempdir().unwrap();
    fs::set_permissions(evidence_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store = EvidenceStore::open(evidence_directory.path().to_owned()).unwrap();
    let failure = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "remediation",
        71,
        None,
        "2026-01-01T12:00:00Z",
    )
    .await;
    let proof = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "remediation-renamed",
        72,
        Some("2026-01-02T11:00:00Z"),
        "2026-01-02T12:00:00Z",
    )
    .await;
    let initial = "2026-01-01T00:00:00Z";
    let later = "2026-01-02T00:00:00Z";
    fixture_run(&mut tx, &workspace, 1, initial, later, "failed", &failure).await;
    fixture_run(
        &mut tx,
        &workspace,
        2,
        later,
        "2026-01-03T00:00:00Z",
        "passed",
        &proof,
    )
    .await;
    let left_behind = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "remediation",
        73,
        None,
        "2026-01-03T12:00:00Z",
    )
    .await;
    fixture_run(
        &mut tx,
        &workspace,
        3,
        "2026-01-03T00:00:00Z",
        "2026-01-04T00:00:00Z",
        "failed",
        &left_behind,
    )
    .await;
    // One pull request read twice, two checks of the same work, then another pull request.
    let mut unapproved = Vec::new();
    for (run, number, merged_at, from, due) in [
        (
            4,
            74,
            "2026-01-04T12:00:00Z",
            "2026-01-04T00:00:00Z",
            "2026-01-05T00:00:00Z",
        ),
        (
            5,
            74,
            "2026-01-04T13:00:00Z",
            "2026-01-05T00:00:00Z",
            "2026-01-06T00:00:00Z",
        ),
        (
            6,
            75,
            "2026-01-06T12:00:00Z",
            "2026-01-06T00:00:00Z",
            "2026-01-07T00:00:00Z",
        ),
    ] {
        let check = fixture_check(
            &mut tx,
            &evidence_store,
            &workspace,
            "remediation",
            number,
            None,
            merged_at,
        )
        .await;
        fixture_run(&mut tx, &workspace, run, from, due, "failed", &check).await;
        unapproved.push(check);
    }
    assert_ne!(unapproved[0], unapproved[1]);
    let artifacts: Vec<(String, String)> = sqlx::query_as(
        "SELECT check_id, artifact_digest FROM github_change_captures
         WHERE workspace_id = $1 AND record IS NULL",
    )
    .bind(&workspace)
    .fetch_all(&mut *tx)
    .await
    .unwrap();
    assert_eq!(artifacts.len(), 6);
    let artifact = |check: &str| {
        let (_, digest) = artifacts.iter().find(|(id, _)| id == check).unwrap();
        evidence_directory.path().join("objects").join(digest)
    };
    let failure_artifact = artifact(&failure);
    let proof_artifact = artifact(&proof);
    tx.commit().await.unwrap();

    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(evidence_store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let cookie = &sign_in(&app, &alice_code).await;
    let bob_cookie = &sign_in(&app, &bob_code).await;

    let (status, page) = call(&app, HISTORY, cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.get("owners").is_none());
    assert_eq!(page["tasks"], json!([]));
    let assign = |actor: &str, owner: &str| {
        json!({
            "workspaceId": workspace, "memberId": actor, "requestId": "same-client-request",
            "failureRunId": "1", "failureCheckId": failure, "ownerMemberId": owner,
        })
    };
    // An owner whose presets could not fix the task is refused, as for every remediation task.
    crate::members::codes::issue_code(&pool, &workspace, "ada", Role::Operator, None)
        .await
        .unwrap();
    sqlx::query(
        "UPDATE workspace_members SET presets = '{administrator}'
         WHERE workspace_id = $1 AND member_id = 'ada'",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        call(&app, HISTORY, cookie, Some(assign("alice", "ada"))).await,
        (
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_remediation_owner"})
        )
    );
    let (first, repeated) = tokio::join!(
        call(&app, HISTORY, cookie, Some(assign("alice", "alice"))),
        call(&app, HISTORY, cookie, Some(assign("alice", "alice"))),
    );
    assert_eq!(first, repeated);
    let (status, task) = first;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(task["ownerMemberId"], "alice");
    assert_eq!(task["failureCheckId"], failure);
    assert_eq!(task["observedAt"], "2026-01-02T00:01:00Z");
    assert!(task["proof"].is_null());
    assert_eq!(task["history"].as_array().unwrap().len(), 1);
    assert_eq!(task["historyTruncated"], false);

    let (status, reassigned) = call(&app, HISTORY, bob_cookie, Some(assign("bob", "bob"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(reassigned["id"], task["id"]);
    assert_eq!(reassigned["ownerMemberId"], "bob");
    assert_eq!(reassigned["history"].as_array().unwrap().len(), 2);
    for (entry, member) in reassigned["history"]
        .as_array()
        .unwrap()
        .iter()
        .zip(["bob", "alice"])
    {
        assert_eq!(entry["kind"], "assigned");
        assert_eq!(entry["taskId"], task["id"]);
        assert_eq!(entry["actorMemberId"], member);
        assert_eq!(entry["ownerMemberId"], member);
    }
    assert_eq!(
        call(&app, HISTORY, cookie, Some(assign("alice", "alice"))).await,
        (StatusCode::OK, reassigned.clone())
    );
    assert_eq!(
        call(&app, HISTORY, cookie, Some(assign("alice", "bob"))).await,
        (
            StatusCode::CONFLICT,
            json!({"error": "remediation_conflict"})
        )
    );

    let verify_path = format!("{HISTORY}/{}/verify", task["id"].as_str().unwrap());
    let confirm = |run: &str, check: &str| {
        json!({
            "workspaceId": workspace, "memberId": "alice", "proofRunId": run, "proofCheckId": check,
        })
    };
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("1", &failure)))
            .await
            .0,
        StatusCode::CONFLICT
    );
    let missing = evidence_directory.path().join("parked-failure");
    fs::rename(&failure_artifact, &missing).unwrap();
    let unavailable = (
        StatusCode::INTERNAL_SERVER_ERROR,
        json!({"error": "access_unavailable"}),
    );
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await,
        unavailable
    );
    fs::rename(&missing, &failure_artifact).unwrap();

    let original = fs::read(&proof_artifact).unwrap();
    let mut corrupt = original.clone();
    corrupt.push(b'\n');
    fs::write(&proof_artifact, corrupt).unwrap();
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await,
        unavailable
    );
    fs::write(&proof_artifact, original).unwrap();

    for (check, artifact) in [(&failure, &failure_artifact), (&proof, &proof_artifact)] {
        let mut record: Value = serde_json::from_slice(&fs::read(artifact).unwrap()).unwrap();
        record["repository"] = json!("example/unrelated");
        assert_eq!(
            github_store::capture_identity(record.clone()).unwrap().0,
            *check
        );
        sqlx::query(
            "UPDATE github_change_captures SET record = $3, artifact_digest = NULL
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(check)
        .bind(Json(record))
        .execute(&pool)
        .await
        .unwrap();
        assert_eq!(
            call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await,
            unavailable
        );
        sqlx::query(
            "UPDATE github_change_captures SET record = NULL, artifact_digest = $3
             WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind(check)
        .bind(artifact.file_name().unwrap().to_str().unwrap())
        .execute(&pool)
        .await
        .unwrap();
    }
    let (status, page) = call(&app, HISTORY, cookie, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(page["tasks"][0], reassigned);

    let (first, repeated) = tokio::join!(
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))),
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))),
    );
    assert_eq!(first, repeated);
    let (status, verified) = first;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(verified["failureCheckId"], failure);
    assert_eq!(verified["observedAt"], task["observedAt"]);
    assert_eq!(verified["proof"]["checkId"], proof);
    assert_eq!(verified["proof"]["observedAt"], "2026-01-03T00:01:00Z");
    let history = verified["history"].as_array().unwrap();
    assert_eq!(history.len(), 3);
    assert_eq!(&history[1..], reassigned["history"].as_array().unwrap());
    assert_eq!(history[0]["kind"], "verified");
    assert_eq!(history[0]["taskId"], task["id"]);
    assert_eq!(history[0]["actorMemberId"], "alice");
    assert_eq!(history[0]["ownerMemberId"], "bob");
    assert_eq!(
        history[0]["actor"],
        json!({"id":"alice","displayName":"Priya Shah","active":true})
    );
    assert_eq!(
        history[0]["owner"],
        json!({"id":"bob","displayName":"","active":true})
    );
    assert_eq!(verified["proof"]["verifiedBy"], "alice");
    assert_eq!(verified["proof"]["verifiedByPerson"], history[0]["actor"]);
    assert_eq!(history[0]["proofRunId"], "2");
    assert_eq!(history[0]["proofCheckId"], proof);
    assert_eq!(
        call(&app, &verify_path, cookie, Some(confirm("2", &proof))).await,
        (StatusCode::OK, verified.clone())
    );

    let mut same_owner = assign("alice", "bob");
    same_owner["requestId"] = json!("verified-same-owner");
    for _ in 0..2 {
        assert_eq!(
            call(&app, HISTORY, cookie, Some(same_owner.clone())).await,
            (StatusCode::OK, verified.clone())
        );
    }
    same_owner["ownerMemberId"] = json!("alice");
    assert_eq!(
        call(&app, HISTORY, cookie, Some(same_owner)).await,
        (
            StatusCode::CONFLICT,
            json!({"error": "remediation_conflict"})
        )
    );
    let receipt_count: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_remediation_assignment_receipts WHERE workspace_id = $1",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(receipt_count, 3);

    let events: Vec<(String, String, Option<String>)> = sqlx::query_as(
        "SELECT kind, member_id, check_id FROM access_events
         WHERE workspace_id = $1 AND kind IN ('github_remediation_assigned', 'github_remediation_verified')
         ORDER BY id",
    )
    .bind(&workspace)
    .fetch_all(&pool)
    .await
    .unwrap();
    assert_eq!(
        events,
        [
            (
                "github_remediation_assigned".into(),
                "alice".into(),
                Some(failure.clone())
            ),
            (
                "github_remediation_assigned".into(),
                "bob".into(),
                Some(failure.clone())
            ),
            (
                "github_remediation_verified".into(),
                "alice".into(),
                Some(proof)
            )
        ]
    );

    crate::members::codes::revoke(&pool, &workspace, "bob")
        .await
        .unwrap();
    let (_, page) = call(&app, HISTORY, cookie, None).await;
    assert_eq!(page["tasks"].as_array().unwrap().len(), 1);
    assert!(page["tasks"][0]["ownerMemberId"].is_null());
    assert_eq!(page["tasks"][0]["proof"], verified["proof"]);
    assert_eq!(page["tasks"][0]["failureCheckId"], failure);
    let mut after_departure = verified["history"].clone();
    for entry in after_departure.as_array_mut().unwrap() {
        for field in ["actor", "owner"] {
            if entry[field]["id"] == "bob" {
                entry[field]["active"] = json!(false);
            }
        }
    }
    assert_eq!(page["tasks"][0]["history"], after_departure);

    let task_id: i64 = task["id"].as_str().unwrap().parse().unwrap();
    for (additional, truncated, oldest_actor) in [(27_i32, false, "alice"), (1, true, "bob")] {
        sqlx::query(
            "INSERT INTO github_remediation_history
                 (workspace_id, task_id, kind, actor_member_id, owner_member_id)
             SELECT $1, $2, 'assigned', 'fixture-actor', 'fixture-owner'
             FROM generate_series(1, $3)",
        )
        .bind(&workspace)
        .bind(task_id)
        .bind(additional)
        .execute(&pool)
        .await
        .unwrap();
        let (status, page) = call(&app, HISTORY, cookie, None).await;
        assert_eq!(status, StatusCode::OK);
        assert_eq!(page["tasks"][0]["historyTruncated"], truncated);
        let shown = page["tasks"][0]["history"].as_array().unwrap();
        assert_eq!(shown.len(), 30);
        assert_eq!(shown.last().unwrap()["actorMemberId"], oldest_actor);
    }
    let total: i64 = sqlx::query_scalar(
        "SELECT count(*) FROM github_remediation_history WHERE workspace_id = $1 AND task_id = $2",
    )
    .bind(&workspace)
    .bind(task_id)
    .fetch_one(&pool)
    .await
    .unwrap();
    assert_eq!(total, 31);

    // A task no run can close, because its repository was taken out of scope, can change hands and
    // closes with a note; back in scope, a run has to close it again.
    let third = |request: &str| {
        json!({
            "workspaceId": workspace, "memberId": "alice", "requestId": request,
            "failureRunId": "3", "failureCheckId": left_behind, "ownerMemberId": "alice",
        })
    };
    let (status, open) = call(&app, HISTORY, cookie, Some(third("left"))).await;
    assert_eq!(status, StatusCode::OK, "{open}");
    let close_path = format!("/api/remediations/{}/close", open["id"].as_str().unwrap());
    let close = json!({"workspaceId": workspace, "memberId": "alice", "note": "Out of scope."});
    let decide = |decision: &'static str| {
        sqlx::query(
            "INSERT INTO github_repositories (workspace_id, installation_id, repository_id,
                 full_name, accessible, decision, reason, decided_name, decided_by_member_id,
                 decided_at)
             VALUES ($1, 2, 51, 'example/remediation', true, $2,
                     CASE WHEN $2 = 'out_of_scope' THEN 'Archived' END, 'example/remediation',
                     CASE WHEN $2 = 'out_of_scope' THEN 'alice' END, now())
             ON CONFLICT (workspace_id, installation_id, repository_id) DO UPDATE
             SET decision = excluded.decision, reason = excluded.reason,
                 decided_by_member_id = excluded.decided_by_member_id,
                 decided_at = excluded.decided_at",
        )
        .bind(&workspace)
        .bind(decision)
        .execute(&pool)
    };
    for decision in ["out_of_scope", "selected"] {
        decide(decision).await.unwrap();
    }
    let (status, refused) = call(&app, &close_path, cookie, Some(close.clone())).await;
    assert_eq!(status, StatusCode::CONFLICT, "{refused}");
    assert_eq!(refused["error"], "connector_connected");
    decide("out_of_scope").await.unwrap();
    let erin_code =
        crate::members::codes::issue_code(&pool, &workspace, "erin", Role::Operator, None)
            .await
            .unwrap();
    let mut to_erin = third("to-erin");
    to_erin["ownerMemberId"] = "erin".into();
    let (status, moved) = call(&app, HISTORY, cookie, Some(to_erin)).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["ownerMemberId"], "erin");
    let back = json!({
        "workspaceId": workspace, "memberId": "alice", "requestId": "back-to-alice",
        "sourceKind": "connector_check", "sourceId": left_behind, "ownerMemberId": "alice",
    });
    let (status, moved) = call(&app, "/api/remediations", cookie, Some(back)).await;
    assert_eq!(status, StatusCode::OK, "{moved}");
    assert_eq!(moved["id"], open["id"]);
    assert_eq!(moved["owner"]["id"], "alice");
    let (status, closed) = call(&app, &close_path, cookie, Some(close)).await;
    assert_eq!(status, StatusCode::OK, "{closed}");
    assert_eq!(closed["status"], "closed_without_proof");
    let (status, refused) = call(&app, HISTORY, cookie, Some(third("again"))).await;
    assert_eq!(status, StatusCode::NOT_FOUND, "{refused}");

    // A later reading of the same pull request finds the open task instead of opening a second one.
    decide("selected").await.unwrap();
    let mut opened = Vec::new();
    for (request, check) in ["first-reading", "second-reading", "other"]
        .iter()
        .zip(&unapproved)
    {
        let mut body = json!({
            "workspaceId": workspace, "memberId": "alice", "requestId": request,
            "sourceKind": "connector_check", "sourceId": check, "ownerMemberId": "alice",
        });
        if *request != "second-reading" {
            body["severity"] = "high".into();
            body["dueOn"] = "2999-01-01".into();
            body["dueReason"] = "Agreed with the owner.".into();
        }
        let (status, task) = call(&app, "/api/remediations", cookie, Some(body)).await;
        assert_eq!(status, StatusCode::OK, "{task}");
        opened.push(task["id"].clone());
    }
    assert_eq!(opened[0], opened[1]);
    assert_ne!(opened[0], opened[2]);

    // A merge without approval can't be undone, so its task closes by a decision with a note, or by
    // a fix document that another member verifies.
    let document: i64 = sqlx::query_scalar(
        "WITH document AS (
             INSERT INTO evidence_documents (workspace_id, title, classification, owner_member_id,
                                             created_by_member_id, request_id)
             VALUES ($1, 'Later review', 'internal', 'alice', 'alice', 'later-review')
             RETURNING id)
         INSERT INTO evidence_document_versions (workspace_id, document_id, version,
             content_digest, size_bytes, content_type, file_name, uploaded_by_member_id, request_id)
         SELECT $1, id, 1, repeat('d', 64), 32, 'text/plain', 'review.txt', 'alice', 'later-review-1'
         FROM document
         RETURNING document_id",
    )
    .bind(&workspace)
    .fetch_one(&pool)
    .await
    .unwrap();
    let erin_cookie = &sign_in(&app, &erin_code).await;
    for (task, step) in [(&opened[0], "send-back"), (&opened[2], "verify")] {
        let path = format!("/api/remediations/{}", task.as_str().unwrap());
        let fix = json!({
            "workspaceId": workspace, "memberId": "alice",
            "documentId": document.to_string(), "documentVersion": 1,
        });
        let (status, fixed) = call(&app, &format!("{path}/fix"), cookie, Some(fix)).await;
        assert_eq!(status, StatusCode::OK, "{fixed}");
        assert_eq!(fixed["status"], "fixed");
        let mut answer = json!({
            "workspaceId": workspace, "memberId": "erin", "expectedFixedAt": fixed["fixedAt"],
        });
        if step == "send-back" {
            answer["reason"] = "Decide it with a note.".into();
        }
        let (status, answered) =
            call(&app, &format!("{path}/{step}"), erin_cookie, Some(answer)).await;
        assert_eq!(status, StatusCode::OK, "{answered}");
        if step == "verify" {
            assert_eq!(answered["status"], "verified");
            assert_eq!(answered["closedBy"], "evidence");
            continue;
        }
        assert_eq!(answered["status"], "open");
        let note = json!({
            "workspaceId": workspace, "memberId": "alice", "note": "Reviewed after the merge.",
        });
        let (status, decided) = call(&app, &format!("{path}/close"), cookie, Some(note)).await;
        assert_eq!(status, StatusCode::OK, "{decided}");
        assert_eq!(decided["status"], "verified");
        assert_eq!(decided["closedBy"], "decision");
    }
}

mod exception_retest;
mod people;

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for a disposable PostgreSQL DB"]
async fn history_names_only_the_people_it_references_and_stays_operator_only() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    let other_workspace = access::random_token().unwrap();
    let mut codes = Vec::new();
    for (member, role) in [
        ("alice", Role::Operator),
        ("bob", Role::Operator),
        ("carol", Role::Operator),
        ("dave", Role::Operator),
        ("reviewer-ruth", Role::Reviewer),
        ("tester-theo", Role::Tester),
        ("participant-pia", Role::Participant),
    ] {
        codes.push(
            crate::members::codes::issue_code(&pool, &workspace, member, role, None)
                .await
                .unwrap(),
        );
    }
    let foreign_code =
        crate::members::codes::issue_code(&pool, &other_workspace, "erin", Role::Operator, None)
            .await
            .unwrap();
    let mut tx = pool.begin().await.unwrap();
    schedules::configure(
        &mut tx,
        &workspace,
        Some(Scope {
            installation_id: NonZeroU64::new(2).unwrap(),
            repository_id: NonZeroU64::new(51).unwrap(),
        }),
        24,
        true,
    )
    .await
    .unwrap();
    let evidence_directory = tempfile::tempdir().unwrap();
    fs::set_permissions(evidence_directory.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let evidence_store = EvidenceStore::open(evidence_directory.path().to_owned()).unwrap();
    let failure = fixture_check(
        &mut tx,
        &evidence_store,
        &workspace,
        "people",
        81,
        None,
        "2026-01-01T12:00:00Z",
    )
    .await;
    fixture_run(
        &mut tx,
        &workspace,
        1,
        "2026-01-01T00:00:00Z",
        "2026-01-02T00:00:00Z",
        "failed",
        &failure,
    )
    .await;
    tx.commit().await.unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: Some(evidence_store),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let mut cookies = Vec::new();
    for code in &codes {
        cookies.push(sign_in(&app, code).await);
    }
    let [alice, bob, _, _, reviewer, tester, participant] = &cookies[..] else {
        unreachable!()
    };
    let foreign = &sign_in(&app, &foreign_code).await;

    let assign = |actor: &str, request: &str, owner: &str| {
        json!({
            "workspaceId": workspace, "memberId": actor, "requestId": request,
            "failureRunId": "1", "failureCheckId": failure, "ownerMemberId": owner,
        })
    };
    let (status, task) = call(&app, HISTORY, alice, Some(assign("alice", "first", "bob"))).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(
        call(&app, HISTORY, bob, Some(assign("bob", "second", "carol")))
            .await
            .0,
        StatusCode::OK
    );

    let (status, page) = call(&app, HISTORY, alice, None).await;
    assert_eq!(status, StatusCode::OK);
    assert!(page.get("owners").is_none());
    assert_eq!(page["tasks"].as_array().unwrap().len(), 1);
    assert_eq!(page["tasks"][0]["ownerMemberId"], "carol");
    let referenced: Vec<&str> = page["tasks"][0]["history"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|entry| [&entry["actorMemberId"], &entry["ownerMemberId"]])
        .map(|member| member.as_str().unwrap())
        .collect();
    assert_eq!(referenced, ["bob", "carol", "alice", "bob"]);
    let body = page.to_string();
    for unreferenced in [
        "dave",
        "reviewer-ruth",
        "tester-theo",
        "participant-pia",
        "erin",
    ] {
        assert!(!body.contains(unreferenced), "{unreferenced} leaked");
    }

    let denied = (StatusCode::FORBIDDEN, json!({"error": "role_not_allowed"}));
    for cookie in [reviewer, tester, participant] {
        assert_eq!(call(&app, HISTORY, cookie, None).await, denied);
    }

    let (status, foreign_page) = call(&app, HISTORY, foreign, None).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(foreign_page["tasks"], json!([]));
    assert!(!foreign_page.to_string().contains("alice"));
    let verify_path = format!("{HISTORY}/{}/verify", task["id"].as_str().unwrap());
    let (status, _) = call(
        &app,
        &verify_path,
        foreign,
        Some(json!({
            "workspaceId": other_workspace, "memberId": "erin",
            "proofRunId": "1", "proofCheckId": failure,
        })),
    )
    .await;
    assert_eq!(status, StatusCode::NOT_FOUND);
}
