//! A failed or insufficient check still covers its period for freshness, but only passing
//! evidence closes a person's evidence request for it, on every list, count and refusal.

use std::{fs, os::unix::fs::PermissionsExt};

use open_compliance_core::canonical_json::sha256_prefixed as sha256;

use super::*;
use crate::evidence_store::EvidenceStore;

const PDF: &[u8] = b"%PDF-1.7 synthetic access review export";

/// Asks for last month's evidence on a new monthly control, then hands the request to `assignee`
/// with a due date a month ago. The control, the request and last month's first and last day.
async fn overdue_request(
    fixture: &Fixture,
    name: &str,
    assignee: &str,
) -> (i64, String, (NaiveDate, NaiveDate)) {
    let control = fixture
        .control(name, "periodic_manual", Some("monthly"), None, None)
        .await;
    let last = fixture.period("monthly", previous(fixture.today, 1)).await;
    let (status, created) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-periods"),
        Some(&fixture.operator),
        Some(
            json!({"workspaceId":fixture.workspace,"memberId":"operator",
            "requestId":format!("ask-{name}"),"expectedRevision":1,"periodStart":last.0}),
        ),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{created}");
    let request = created["request"]["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE control_evidence_requests SET assignee_member_id=$3,due_on=$4
         WHERE workspace_id=$1 AND id=$2",
    )
    .bind(&fixture.workspace)
    .bind(request.parse::<i64>().unwrap())
    .bind(assignee)
    .bind(previous(fixture.today, 1))
    .execute(&fixture.pool)
    .await
    .unwrap();
    (control, request, last)
}

/// Links to `control` a check that ended with `result` when it ran on `on` (UTC noon).
async fn link_check(fixture: &Fixture, control: i64, letter: &str, result: &str, on: NaiveDate) {
    let check_id = format!("northwind-{}", letter.repeat(72));
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,'Quarterly access review','Synthetic','northwind/payments-api',
                 ($3::date+time '12:00') AT TIME ZONE 'UTC',$4::check_status,'Fixture')",
    )
    .bind(&fixture.workspace)
    .bind(&check_id)
    .bind(on)
    .bind(result)
    .execute(&fixture.pool)
    .await
    .unwrap();
    let (status, review) = call(
        &fixture.app,
        &format!("/api/checks/{check_id}/review"),
        Some(&fixture.operator),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{review}");
    let (status, linked) = call(
        &fixture.app,
        &format!("{CONTROLS}/{control}/evidence-links"),
        Some(&fixture.operator),
        Some(json!({
            "workspaceId":fixture.workspace,"memberId":"operator","expectedRevision":1,
            "checkId":check_id,"evidenceRevisionDigest":review["evidenceRevisionDigest"]
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{linked}");
    assert_eq!(linked["link"]["result"], result);
}

/// A GET by the fixture operator that must succeed.
async fn read(fixture: &Fixture, path: &str) -> Value {
    let (status, body) = call(&fixture.app, path, Some(&fixture.operator), None).await;
    assert_eq!(status, StatusCode::OK, "{path}: {body}");
    body
}

/// The IDs of `rows` (an array of records with an `id`).
fn ids(rows: &Value) -> Vec<String> {
    rows.as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn a_failed_or_insufficient_check_leaves_the_request_waiting_and_a_passing_one_closes_it() {
    let fixture = fixture().await;
    let (control, request, last) = overdue_request(&fixture, "check-cover", "participant").await;
    let detail = format!("{CONTROLS}/{control}/evidence-requests/{request}");
    let register = format!("/api/workspace/evidence-requests?control={control}");
    let open_count = || async {
        let listed = read(&fixture, CONTROLS).await;
        listed["controls"]
            .as_array()
            .unwrap()
            .iter()
            .find(|row| row["id"].as_str().and_then(|id| id.parse().ok()) == Some(control))
            .unwrap()["sectionCounts"]["openEvidenceRequests"]
            .clone()
    };
    let participant_work = || async {
        let (status, work) = call(
            &fixture.app,
            "/api/my-work",
            Some(&fixture.participant),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{work}");
        requests_in_work(&work)
    };

    link_check(&fixture, control, "a", "failed", last.1).await;
    link_check(&fixture, control, "b", "insufficient_evidence", last.1).await;
    // The checks still cover the period for freshness, but the request waits for its assignee.
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "covered", "{period}");
    assert_eq!(period["request"]["covered"], false, "{period}");
    assert_eq!(period["request"]["overdue"], true);
    assert_eq!(participant_work().await, vec![request.clone()]);
    let opened = read(&fixture, &detail).await;
    assert_eq!(opened["request"]["period"]["covered"], false, "{opened}");
    assert_eq!(opened["request"]["overdue"], true);
    let row = read(&fixture, &register).await["requests"][0].clone();
    assert_eq!(row["id"], request.as_str(), "{row}");
    assert_eq!(row["awaitingSubmission"], true, "{row}");
    assert_eq!(row["state"], "overdue");
    assert_eq!(open_count().await, 1);

    // A passing check for the period closes the request, whoever linked it.
    link_check(&fixture, control, "c", "passed", last.1).await;
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "covered", "{period}");
    assert_eq!(period["request"]["covered"], true, "{period}");
    assert_eq!(period["request"]["overdue"], false);
    assert!(participant_work().await.is_empty());
    let closed = read(&fixture, &detail).await;
    assert_eq!(closed["request"]["period"]["covered"], true, "{closed}");
    assert_eq!(closed["request"]["overdue"], false);
    let row = read(&fixture, &register).await["requests"][0].clone();
    assert_eq!(row["awaitingSubmission"], false, "{row}");
    assert_ne!(row["state"], "overdue", "{row}");
    assert_eq!(open_count().await, 0);

    // A failed check linked after the passing one does not reopen the request: the passing
    // evidence still stands for the period.
    link_check(&fixture, control, "d", "failed", last.1).await;
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["request"]["covered"], true, "{period}");
    assert!(participant_work().await.is_empty());
    assert_eq!(open_count().await, 0);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn the_job_asks_for_a_period_only_a_failed_check_covers_whenever_the_check_was_linked() {
    let fixture = fixture().await;
    let control = fixture
        .control(
            "failed-first",
            "periodic_manual",
            Some("monthly"),
            None,
            None,
        )
        .await;
    let last = fixture.period("monthly", previous(fixture.today, 1)).await;
    // A failed check for last month, linked before the job runs, still covers the period for
    // freshness but does not stop the request a passing answer would.
    link_check(&fixture, control, "e", "failed", last.1).await;
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["state"], "covered", "{period}");
    assert!(period["request"].is_null(), "{period}");
    assert_eq!(
        job::run_for(&fixture.pool, Some(last.0), Some(&fixture.workspace))
            .await
            .unwrap(),
        1
    );
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["request"]["covered"], false, "{period}");

    // A passing check settles the period: the request closes and the next run asks for nothing.
    link_check(&fixture, control, "f", "passed", last.1).await;
    assert_eq!(
        job::run_for(&fixture.pool, Some(last.0), Some(&fixture.workspace))
            .await
            .unwrap(),
        0
    );
    let period = period_starting(&fixture.periods(control, "").await, last.0);
    assert_eq!(period["request"]["covered"], true, "{period}");
    assert_eq!(fixture.request_rows(control).await, 1);
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn missing_owners_and_overdue_evidence_list_a_request_until_a_passing_check_covers_it() {
    let fixture = fixture().await;
    let (control, request, last) = overdue_request(&fixture, "unowned-cover", "deputy").await;
    crate::members::codes::revoke(&fixture.pool, &fixture.workspace, "deputy")
        .await
        .unwrap();
    let unowned = || async {
        let attention = read(&fixture, "/api/workspace/readiness/needs-attention").await;
        attention["groups"]["missingOwners"]["rows"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|row| row["recordKind"] == "evidence_request")
            .map(|row| row["id"].as_str().unwrap().to_owned())
            .collect::<Vec<_>>()
    };
    let overdue = || async {
        let page = read(
            &fixture,
            "/api/workspace/readiness/evidence-requests?scope=all",
        )
        .await;
        (ids(&page["requests"]), page["totalOverdue"].clone())
    };

    link_check(&fixture, control, "a", "failed", last.1).await;
    assert_eq!(unowned().await, vec![request.clone()]);
    assert_eq!(overdue().await, (vec![request.clone()], json!(1)));

    link_check(&fixture, control, "c", "passed", last.1).await;
    assert!(unowned().await.is_empty());
    assert_eq!(overdue().await, (Vec::new(), json!(0)));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn token_choices_and_scope_open_work_list_a_request_until_a_passing_check_covers_it() {
    let fixture = fixture().await;
    let (control, request, last) = overdue_request(&fixture, "choice-cover", "operator").await;
    let choices = || async {
        let page = read(&fixture, "/api/api-tokens/upload-targets/evidence-requests").await;
        ids(&page["evidenceRequests"])
    };
    let open_work = || async {
        let open = read(
            &fixture,
            &format!("/api/program/scope/{}/open-work", fixture.scope),
        )
        .await;
        (
            ids(&open["evidenceRequests"]),
            open["openEvidenceRequests"].clone(),
        )
    };

    link_check(&fixture, control, "a", "failed", last.1).await;
    assert_eq!(choices().await, vec![request.clone()]);
    assert_eq!(open_work().await, (vec![request.clone()], json!(1)));

    link_check(&fixture, control, "c", "passed", last.1).await;
    assert!(choices().await.is_empty());
    assert_eq!(open_work().await, (Vec::new(), json!(0)));
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn upload_and_reassign_refuse_a_request_only_once_a_passing_check_covers_it() {
    let fixture = fixture().await;
    let (control, request, last) = overdue_request(&fixture, "refusal-cover", "operator").await;
    // Uploads need private document storage, which the fixture app does not configure.
    let root = tempfile::tempdir().unwrap();
    fs::set_permissions(root.path(), fs::Permissions::from_mode(0o700)).unwrap();
    let storing = crate::app(
        AppState {
            pool: fixture.pool.clone(),
            evidence_store: Some(EvidenceStore::open(root.path().to_path_buf()).unwrap()),
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let owner = sign_in(
        &fixture.pool,
        &storing,
        &fixture.workspace,
        "owner",
        Role::Operator,
    )
    .await;
    let detail = format!("{CONTROLS}/{control}/evidence-requests/{request}");
    let upload = |member: &'static str, cookie: &str, key: &'static str| {
        let sent = Request::post(format!(
            "{detail}/documents?workspaceId={}&memberId={member}&requestId={key}\
             &title=Access%20review&classification=internal&fileName=access-review.pdf&sha256={}",
            fixture.workspace,
            sha256(PDF)
        ))
        .header(header::ORIGIN, ORIGIN)
        .header(header::COOKIE, cookie)
        .header(header::CONTENT_TYPE, "application/pdf")
        .body(Body::from(PDF))
        .unwrap();
        let app = storing.clone();
        async move {
            let response = app.oneshot(sent).await.unwrap();
            let status = response.status();
            let bytes = to_bytes(response.into_body(), usize::MAX).await.unwrap();
            (status, serde_json::from_slice::<Value>(&bytes).unwrap())
        }
    };
    let reassign = |key: &str, to: &str| {
        json!({"workspaceId":fixture.workspace,"memberId":"operator","requestId":key,
            "assigneeMemberId":to,"reason":"The export moved to another team."})
    };
    let covered = (
        StatusCode::CONFLICT,
        json!({"error":"evidence_request_covered"}),
    );

    // A failed check covers the period, yet the request still takes a file and a new assignee.
    link_check(&fixture, control, "a", "failed", last.1).await;
    let (status, uploaded) = upload("operator", &fixture.operator, "file-after-failed").await;
    assert_eq!(status, StatusCode::CREATED, "{uploaded}");
    let (status, moved) = call(
        &fixture.app,
        &format!("{detail}/reassign"),
        Some(&fixture.operator),
        Some(reassign("move-after-failed", "owner")),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{moved}");

    // Once a passing check covers it, both refuse it as covered.
    link_check(&fixture, control, "c", "passed", last.1).await;
    assert_eq!(upload("owner", &owner, "file-after-passed").await, covered);
    assert_eq!(
        call(
            &fixture.app,
            &format!("{detail}/reassign"),
            Some(&fixture.operator),
            Some(reassign("move-after-passed", "operator")),
        )
        .await,
        covered
    );
}
