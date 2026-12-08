use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, StatusCode, header},
};
use chrono::{DateTime, Utc};
use open_compliance_google_workspace::{AccountObservation, RULE_VERSION, Scope, SourceError};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use super::{
    CoverageReason, Outcome, Provider, google,
    health::{self, HealthChange, HealthState},
    portable, store,
};
use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
    test_catalog::replayable_rules,
};

const ORIGIN: &str = "http://127.0.0.1:3000";

async fn sign_in(pool: &PgPool, app: &Router, workspace: &str, member: &str, role: Role) -> String {
    let code = crate::members::codes::issue_code(pool, workspace, member, role, None)
        .await
        .unwrap();
    let response = app
        .clone()
        .oneshot(
            Request::post("/api/session")
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .body(Body::from(json!({"code":code}).to_string()))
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

async fn call(app: &Router, path: &str, cookie: &str, body: Option<Value>) -> (StatusCode, Value) {
    let request = if body.is_some() {
        Request::post(path)
            .header(header::ORIGIN, ORIGIN)
            .header(header::CONTENT_TYPE, "application/json")
    } else {
        Request::get(path)
    };
    let response = app
        .clone()
        .oneshot(
            request
                .header(header::COOKIE, cookie)
                .body(body.map_or_else(Body::empty, |value| Body::from(value.to_string())))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

async fn export(
    app: &Router,
    check_id: &str,
    cookie: &str,
    workspace: &str,
) -> (StatusCode, String, Vec<u8>) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!("/api/checks/{check_id}/connector-record"))
                .header(header::ORIGIN, ORIGIN)
                .header(header::CONTENT_TYPE, "application/json")
                .header(header::COOKIE, cookie)
                .body(Body::from(json!({"workspaceId":workspace}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let status = response.status();
    let digest = response
        .headers()
        .get("x-content-sha256")
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (status, digest, bytes.to_vec())
}

fn time(value: &str) -> DateTime<Utc> {
    DateTime::parse_from_rfc3339(value)
        .unwrap()
        .with_timezone(&Utc)
}

fn account(id: &str, enforced: bool) -> AccountObservation {
    AccountObservation {
        user_id: id.into(),
        customer_id: "C03northwind".into(),
        super_admin: true,
        suspended: false,
        archived: false,
        enrolled: true,
        enforced,
        primary_email: None,
        name: None,
    }
}

async fn record(
    pool: &PgPool,
    workspace: &str,
    finished: &str,
    observations: &[AccountObservation],
    error: Option<SourceError>,
) -> Recorded {
    let scope = Scope::new("C03northwind".into(), vec!["201".into(), "202".into()]).unwrap();
    let result = google::result(&scope, time(finished), time(finished), observations, error);
    let mut tx = pool.begin().await.unwrap();
    let check_id = store::record(&mut tx, workspace, &result).await.unwrap();
    tx.commit().await.unwrap();
    Recorded {
        check_id,
        outcome: result.outcome(),
    }
}

struct Recorded {
    check_id: String,
    outcome: Outcome,
}

async fn status(pool: &PgPool, workspace: &str, check_id: &str) -> String {
    sqlx::query_scalar("SELECT status::text FROM checks WHERE workspace_id = $1 AND id = $2")
        .bind(workspace)
        .bind(check_id)
        .fetch_one(pool)
        .await
        .unwrap()
}

#[test]
fn incomplete_coverage_never_passes() {
    let scope = Scope::new("C03northwind".into(), vec!["1".into(), "2".into()]).unwrap();
    let now = time("2026-11-20T10:00:00Z");
    let passing = [account("1", true), account("2", true)];
    let complete = google::result(&scope, now, now, &passing, None);
    assert_eq!(complete.outcome(), Outcome::Passed);
    for error in [
        SourceError::Authentication,
        SourceError::ScopeDenied,
        SourceError::RateLimited,
        SourceError::Unavailable,
    ] {
        // Every returned record satisfies the rule, but the source stopped early.
        let partial = google::result(&scope, now, now, &passing[..1], Some(error));
        assert_eq!(partial.outcome(), Outcome::InsufficientEvidence);
        assert_eq!(
            partial.collection().coverage.state(),
            super::CoverageState::Partial
        );
    }
    // A failure seen before the source stopped stays a failure.
    let single = Scope::new("C03northwind".into(), vec!["1".into()]).unwrap();
    let failing = [account("1", false)];
    let failed = google::result(&single, now, now, &failing, Some(SourceError::RateLimited));
    assert_eq!(failed.outcome(), Outcome::Failed);
    assert_eq!(
        failed.collection().coverage.reasons(),
        [CoverageReason::RateLimit]
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn google_checks_are_reviewable_evidence_that_health_and_manual_evidence_never_change() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let foreign_workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let auditor = sign_in(&pool, &app, &workspace, "auditor", Role::Reviewer).await;
    let tester = sign_in(&pool, &app, &workspace, "tester", Role::Tester).await;
    let participant = sign_in(&pool, &app, &workspace, "participant", Role::Participant).await;
    let granted = sign_in(&pool, &app, &workspace, "granted", Role::Reviewer).await;
    let foreign = sign_in(&pool, &app, &foreign_workspace, "operator", Role::Operator).await;

    // A revoked credential part-way through: one account read, both would pass.
    let partial = record(
        &pool,
        &workspace,
        "2026-11-18T09:00:00Z",
        &[account("201", true)],
        Some(SourceError::Authentication),
    )
    .await;
    assert_eq!(partial.outcome, Outcome::InsufficientEvidence);
    let failing = record(
        &pool,
        &workspace,
        "2026-11-20T09:00:00Z",
        &[account("201", true), account("202", false)],
        None,
    )
    .await;
    assert_eq!(failing.outcome, Outcome::Failed);
    let duplicate = record(
        &pool,
        &workspace,
        "2026-11-20T09:00:00Z",
        &[account("201", true), account("202", false)],
        None,
    )
    .await;
    assert_eq!(duplicate.check_id, failing.check_id);
    let stored: i64 =
        sqlx::query_scalar("SELECT count(*) FROM checks WHERE workspace_id = $1 AND id = $2")
            .bind(&workspace)
            .bind(&failing.check_id)
            .fetch_one(&pool)
            .await
            .unwrap();
    assert_eq!(stored, 1);

    // The check appears in Evidence with its source and coverage.
    let (code, list) = call(&app, "/api/check-summaries", &operator, None).await;
    assert_eq!(code, StatusCode::OK, "{list}");
    let listed: Vec<&Value> = list["checks"].as_array().unwrap().iter().collect();
    assert_eq!(listed.len(), 2);
    let partial_path = format!("/api/checks/{}", partial.check_id);
    let (_, detail) = call(&app, &partial_path, &operator, None).await;
    assert_eq!(detail["check"]["status"], "insufficient_evidence");
    assert_eq!(detail["check"]["source"]["provider"], "google_workspace");
    assert_eq!(detail["check"]["source"]["coverage"], "partial");
    assert_eq!(
        detail["check"]["source"]["coverageReasons"],
        json!(["missing_permission"])
    );
    // Reviewers without a grant, testers and other workspaces cannot read it; participants are
    // refused by role.
    let hidden = (StatusCode::NOT_FOUND, json!({"error":"not_found"}));
    for (cookie, refused) in [
        (&auditor, StatusCode::NOT_FOUND),
        (&tester, StatusCode::NOT_FOUND),
        (&participant, StatusCode::FORBIDDEN),
        (&foreign, StatusCode::NOT_FOUND),
    ] {
        let (code, _) = call(&app, &partial_path, cookie, None).await;
        assert_eq!(code, refused);
    }
    let failing_review = format!("/api/checks/{}/review", failing.check_id);
    assert_eq!(call(&app, &failing_review, &foreign, None).await, hidden);

    // Delivering the same run twice leaves one check revision.
    let (code, review) = call(&app, &failing_review, &operator, None).await;
    assert_eq!(code, StatusCode::OK, "{review}");
    let digest = review["evidenceRevisionDigest"]
        .as_str()
        .unwrap()
        .to_owned();
    record(
        &pool,
        &workspace,
        "2026-11-20T09:00:00Z",
        &[account("201", true), account("202", false)],
        None,
    )
    .await;
    assert_eq!(
        call(&app, &failing_review, &operator, None).await.1["evidenceRevisionDigest"],
        digest
    );

    // Link the failing check to a control revision, then add manual evidence.
    let (code, control) = call(
        &app,
        "/api/controls",
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"admin-2sv",
            "title":"Administrator sign-in protection","objective":"Protect privileged accounts.",
            "scope":"Google Workspace","ownerMemberId":"operator","applicability":"applicable",
            "nextReviewOn":"2027-03-01"
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{control}");
    let control_id = control["control"]["id"].as_str().unwrap();
    let links = format!("/api/controls/{control_id}/evidence-links");
    let (code, link) = call(
        &app,
        &links,
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","expectedRevision":1,
            "checkId":failing.check_id,"evidenceRevisionDigest":digest,
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{link}");
    assert_eq!(link["link"]["result"], "failed");
    let manual = format!("/api/controls/{control_id}/manual-evidence");
    let (code, uploaded) = call(
        &app,
        &manual,
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"screenshot","expectedRevision":1,
            "title":"Admin console screenshot","documentReference":"ADMIN_2SV_2026-11.png",
            "documentDigest":format!("sha256:{}", "b".repeat(64)),"evidenceOn":"2026-11-21",
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{uploaded}");
    // Manual evidence never masks the automated result: both stay visible.
    let (_, linked) = call(&app, &links, &operator, None).await;
    assert!(
        linked.to_string().contains("\"result\":\"failed\""),
        "{linked}"
    );
    let (_, manual_list) = call(&app, &manual, &operator, None).await;
    assert!(manual_list.to_string().contains("ADMIN_2SV_2026-11.png"));
    assert_eq!(status(&pool, &workspace, &failing.check_id).await, "failed");

    // Select the Google check for an audit engagement.
    let (code, engagement) = call(
        &app,
        "/api/audit-engagements",
        &operator,
        Some(json!({
            "workspaceId":workspace,"memberId":"operator","requestId":"q4-access",
            "title":"Q4 access review","periodFrom":"2026-11-01","accessStartsOn":"2026-01-01", "accessEndsOn":"2999-12-31", "periodUntil":"2026-12-01",
            "reviewerMemberId":"auditor",
            "selections":[{"kind":"check","checkId":failing.check_id,"evidenceRevisionDigest":digest}]
        })),
    )
    .await;
    assert_eq!(code, StatusCode::CREATED, "{engagement}");
    let (code, released) = call(
        &app,
        &format!(
            "/api/audit-engagements/{}/release",
            engagement["id"].as_str().unwrap()
        ),
        &operator,
        Some(json!({"workspaceId":workspace,"memberId":"operator"})),
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{released}");

    // Health changes and disconnection never alter or remove stored results.
    let mut tx = pool.begin().await.unwrap();
    for state in [HealthState::Revoked, HealthState::NotConfigured] {
        health::record(
            &mut tx,
            &workspace,
            Provider::GoogleWorkspace,
            HealthChange {
                state,
                reason: Some(CoverageReason::MissingPermission),
            },
        )
        .await
        .unwrap();
    }
    assert_eq!(
        health::current(&mut tx, &workspace, Provider::GoogleWorkspace)
            .await
            .unwrap(),
        HealthState::NotConfigured
    );
    tx.commit().await.unwrap();
    assert_eq!(status(&pool, &workspace, &failing.check_id).await, "failed");
    assert_eq!(
        status(&pool, &workspace, &partial.check_id).await,
        "insufficient_evidence"
    );
    let (_, after) = call(&app, "/api/check-summaries", &operator, None).await;
    assert_eq!(after["checks"].as_array().unwrap().len(), 2);
    let (_, linked_after) = call(&app, &links, &operator, None).await;
    assert_eq!(linked_after, linked);
    let engagement_id = engagement["id"].as_str().unwrap();
    let (code, kept) = call(
        &app,
        &format!("/api/audit-engagements/{engagement_id}"),
        &operator,
        None,
    )
    .await;
    assert_eq!(code, StatusCode::OK, "{kept}");
    assert!(kept.to_string().contains(&failing.check_id));
    // A later passing run is a new check; the failing result keeps its outcome.
    let later = record(
        &pool,
        &workspace,
        "2026-11-25T09:00:00Z",
        &[account("201", true), account("202", true)],
        None,
    )
    .await;
    assert_eq!(later.outcome, Outcome::Passed);
    assert_eq!(status(&pool, &workspace, &failing.check_id).await, "failed");

    // Export any contract check and replay it offline.
    let (code, digest, bytes) = export(&app, &failing.check_id, &operator, &workspace).await;
    assert_eq!(code, StatusCode::OK);
    let verified = portable::verify(bytes.as_slice(), &digest, replayable_rules()).unwrap();
    assert_eq!(verified.outcome, Outcome::Failed);
    let (_, partial_digest, partial_bytes) =
        export(&app, &partial.check_id, &operator, &workspace).await;
    assert_eq!(
        portable::verify(
            partial_bytes.as_slice(),
            &partial_digest,
            replayable_rules()
        )
        .unwrap()
        .outcome,
        Outcome::InsufficientEvidence
    );
    // A partial record relabelled as passed fails replay even under a recomputed address.
    let mut relabelled: Value = serde_json::from_slice(&partial_bytes).unwrap();
    relabelled["record"]["outcome"] = json!("passed");
    let mut document = relabelled["record"].clone();
    document.sort_all_objects();
    relabelled["checkId"] = json!(format!(
        "{}-{:x}",
        google::RULE.check_prefix,
        <sha2::Sha256 as sha2::Digest>::digest(serde_json::to_vec(&document).unwrap())
    ));
    let relabelled = serde_json::to_vec(&relabelled).unwrap();
    assert!(
        portable::verify(
            relabelled.as_slice(),
            &open_compliance_google_workspace::portable::digest(&relabelled),
            replayable_rules(),
        )
        .is_err()
    );
    assert!(portable::verify(bytes.as_slice(), &partial_digest, replayable_rules()).is_err());
    // A GitHub check exports and replays through the same route.
    let mut tx = pool.begin().await.unwrap();
    let github = crate::github_routes::tests::kit::github_check(&mut tx, &workspace).await;
    tx.commit().await.unwrap();
    let (code, github_digest, github_bytes) = export(&app, &github, &operator, &workspace).await;
    assert_eq!(code, StatusCode::OK);
    let github_verified =
        portable::verify(github_bytes.as_slice(), &github_digest, replayable_rules()).unwrap();
    assert_eq!(github_verified.outcome, Outcome::Passed);
    assert_eq!(github_verified.check_id, github);
    // Reviewers without a grant, testers and other workspaces cannot export it.
    sqlx::query(
        "INSERT INTO review_grants (workspace_id, member_id, check_id) VALUES ($1, 'granted', $2)",
    )
    .bind(&workspace)
    .bind(&failing.check_id)
    .execute(&pool)
    .await
    .unwrap();
    assert_eq!(
        export(&app, &failing.check_id, &granted, &workspace)
            .await
            .0,
        StatusCode::OK
    );
    for (cookie, ws, refused) in [
        (&auditor, &workspace, StatusCode::NOT_FOUND),
        (&tester, &workspace, StatusCode::NOT_FOUND),
        (&participant, &workspace, StatusCode::FORBIDDEN),
        (&foreign, &foreign_workspace, StatusCode::NOT_FOUND),
        (&foreign, &workspace, StatusCode::NOT_FOUND),
    ] {
        assert_eq!(export(&app, &failing.check_id, cookie, ws).await.0, refused);
    }
}

async fn google_export(app: &Router, run: i64, cookie: &str) -> (StatusCode, String) {
    let response = app
        .clone()
        .oneshot(
            Request::post(format!(
                "/api/connectors/google-workspace/runs/{run}/export"
            ))
            .header(header::ORIGIN, ORIGIN)
            .header(header::COOKIE, cookie)
            .body(Body::empty())
            .unwrap(),
        )
        .await
        .unwrap();
    let digest = response
        .headers()
        .get("x-content-sha256")
        .map(|value| value.to_str().unwrap().to_owned())
        .unwrap_or_default();
    (response.status(), digest)
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn stored_google_receipts_gain_one_check_each_and_stay_unchanged() {
    let pool = PgPool::connect(
        &std::env::var("OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL").unwrap(),
    )
    .await
    .unwrap();
    open_compliance_migrations::MIGRATOR
        .run(&pool)
        .await
        .unwrap();
    let workspace = access::random_token().unwrap();
    let app = crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github: None,
        },
        Path::new("unused"),
    );
    let operator = sign_in(&pool, &app, &workspace, "operator", Role::Operator).await;
    let account = |id: &str| {
        json!({"id": id, "customerId": "C03northwind", "isAdmin": true, "suspended": false,
               "archived": false, "isEnrolledIn2Sv": true, "isEnforcedIn2Sv": true})
    };
    let receipts = [
        json!({"customerId": "C03northwind", "selectedUserIds": ["201", "202"],
               "coverage": "complete", "sourceError": null,
               "check": {"ruleVersion": RULE_VERSION, "outcome": "passed"},
               "observations": [account("201"), account("202")]}),
        json!({"customerId": "C03northwind", "selectedUserIds": ["201", "202"],
               "coverage": "incomplete", "sourceError": "authentication",
               "check": {"ruleVersion": RULE_VERSION, "outcome": "insufficient_evidence"},
               "observations": []}),
        json!({"unexpected": true}),
    ];
    let mut runs = Vec::new();
    for (day, receipt) in receipts.iter().enumerate() {
        let id: i64 = sqlx::query_scalar(
            "INSERT INTO google_directory_runs (workspace_id, member_id, recorded_at, receipt)
             VALUES ($1, 'operator', $2, $3) RETURNING id",
        )
        .bind(&workspace)
        .bind(time("2026-11-10T09:00:00Z") + chrono::Duration::days(day as i64))
        .bind(receipt)
        .fetch_one(&pool)
        .await
        .unwrap();
        runs.push(id);
    }
    let stored = || async {
        sqlx::query_as::<_, (String, Option<String>, Option<String>)>(
            "SELECT run.receipt::text, run.check_id, checks.status::text
             FROM google_directory_runs run
             LEFT JOIN checks ON checks.workspace_id = run.workspace_id AND checks.id = run.check_id
             WHERE run.workspace_id = $1 ORDER BY run.id",
        )
        .bind(&workspace)
        .fetch_all(&pool)
        .await
        .unwrap()
    };
    let count = |table: &'static str| {
        let pool = pool.clone();
        let workspace = workspace.clone();
        async move {
            sqlx::query_scalar::<_, i64>(&format!(
                "SELECT count(*) FROM {table} WHERE workspace_id = $1"
            ))
            .bind(&workspace)
            .fetch_one(&pool)
            .await
            .unwrap()
        }
    };
    let before = stored().await;
    let mut exports = Vec::new();
    for run in &runs[..2] {
        exports.push(google_export(&app, *run, &operator).await);
    }
    assert!(
        exports.iter().all(|(code, _)| *code == StatusCode::OK),
        "{exports:?}"
    );

    super::google::record_stored_runs(&pool).await.unwrap();
    let first = stored().await;
    let totals = (
        count("checks").await,
        count("observations").await,
        count("connector_check_records").await,
    );
    super::google::record_stored_runs(&pool).await.unwrap();

    assert_eq!(stored().await, first);
    assert_eq!(
        (
            count("checks").await,
            count("observations").await,
            count("connector_check_records").await
        ),
        totals
    );
    assert_eq!(totals, (2, 2, 2));
    for (index, (receipt, check, status)) in first.iter().enumerate() {
        assert_eq!(receipt, &before[index].0);
        match index {
            0 => assert_eq!(status.as_deref(), Some("passed")),
            1 => assert_eq!(status.as_deref(), Some("insufficient_evidence")),
            _ => assert_eq!(check, &None),
        }
    }
    for (run, exported) in runs[..2].iter().zip(&exports) {
        assert_eq!(&google_export(&app, *run, &operator).await, exported);
    }
    let (code, digest, bytes) =
        export(&app, first[0].1.as_deref().unwrap(), &operator, &workspace).await;
    assert_eq!(code, StatusCode::OK);
    assert_eq!(
        portable::verify(bytes.as_slice(), &digest, replayable_rules())
            .unwrap()
            .outcome,
        Outcome::Passed
    );
}

#[test]
fn stored_provider_coverage_and_reason_values_read_back_to_their_variant() {
    for provider in [
        Provider::Github,
        Provider::GoogleWorkspace,
        Provider::GoogleCloud,
        Provider::Azure,
        Provider::AzureDevops,
        Provider::Bitbucket,
        Provider::Gitlab,
    ] {
        assert_eq!(Provider::parse(provider.as_str()), Some(provider));
    }
    for state in [
        super::CoverageState::Complete,
        super::CoverageState::Partial,
        super::CoverageState::Unknown,
    ] {
        assert_eq!(super::CoverageState::parse(state.as_str()), Some(state));
    }
    for reason in [
        CoverageReason::MissingPermission,
        CoverageReason::PaginationGap,
        CoverageReason::RateLimit,
        CoverageReason::SourceUnavailable,
        CoverageReason::OutOfLicence,
    ] {
        assert_eq!(CoverageReason::parse(reason.as_str()), Some(reason));
    }
    assert_eq!(Provider::parse("unknown_host"), None);
}
