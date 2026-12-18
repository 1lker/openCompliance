use std::path::Path;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::{Request, Response, StatusCode, header},
};
use serde_json::{Value, json};
use sqlx::PgPool;
use tower::ServiceExt;

use crate::{
    AppState,
    access::{self, AccessPolicy, Role},
};

const ORIGIN: &str = "http://127.0.0.1:3000";
const REVIEW: &str = "/api/checks/change-approval/review";
const DISPOSITION: &str = "/api/checks/change-approval/review/disposition";
const FOLLOW_UPS: &str = "/api/checks/change-approval/review/follow-ups";

async fn send(
    app: &Router,
    path: &str,
    cookie: Option<&str>,
    origin: &str,
    payload: Option<Value>,
) -> Response<Body> {
    let mut request = match payload {
        Some(body) => Request::post(path)
            .header(header::ORIGIN, origin)
            .header(header::CONTENT_TYPE, "application/json")
            .body(Body::from(body.to_string())),
        None => Request::get(path).body(Body::empty()),
    }
    .unwrap();
    if let Some(cookie) = cookie {
        request
            .headers_mut()
            .insert(header::COOKIE, cookie.parse().unwrap());
    }
    app.clone().oneshot(request).await.unwrap()
}

async fn result(response: Response<Body>) -> (StatusCode, Value) {
    assert_eq!(response.headers()[header::CACHE_CONTROL], "no-store");
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 128 * 1024).await.unwrap();
    (status, serde_json::from_slice(&bytes).unwrap())
}

async fn call(
    app: &Router,
    path: &str,
    cookie: &str,
    payload: Option<Value>,
) -> (StatusCode, Value) {
    result(send(app, path, Some(cookie), ORIGIN, payload).await).await
}

async fn sign_in(app: &Router, code: String) -> String {
    let response = send(
        app,
        "/api/session",
        None,
        ORIGIN,
        Some(json!({"code": code})),
    )
    .await;
    assert_eq!(response.status(), StatusCode::NO_CONTENT);
    response.headers()[header::SET_COOKIE]
        .to_str()
        .unwrap()
        .split(';')
        .next()
        .unwrap()
        .to_owned()
}

fn action(
    workspace: &str,
    member: &str,
    revision: &str,
    request_id: &str,
    details: Value,
) -> Value {
    let mut body = json!({
        "workspaceId": workspace, "memberId": member,
        "evidenceRevisionDigest": revision, "requestId": request_id,
    });
    body.as_object_mut()
        .unwrap()
        .extend(details.as_object().unwrap().clone());
    body
}

struct ConnectorCheckFixture<'a> {
    id: &'a str,
    title: &'a str,
    description: &'a str,
    repository: &'a str,
    checked_at: &'a str,
    status: &'a str,
    rule: &'a str,
    provider: &'a str,
    rule_id: &'a str,
    target_id: &'a str,
    target_name: &'a str,
    coverage: &'a str,
    coverage_reasons: &'a [&'a str],
    record: Value,
    observation_id: &'a str,
    observation_label: &'a str,
    observation_detail: &'a str,
    observation_source: &'a str,
}

async fn insert_connector_check(
    pool: &PgPool,
    workspace: &str,
    fixture: &ConnectorCheckFixture<'_>,
) {
    sqlx::query(
        "INSERT INTO checks
             (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7::check_status, $8)",
    )
    .bind(workspace)
    .bind(fixture.id)
    .bind(fixture.title)
    .bind(fixture.description)
    .bind(fixture.repository)
    .bind(fixture.checked_at)
    .bind(fixture.status)
    .bind(fixture.rule)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
             (workspace_id, check_id, provider, rule_id, rule_version, target_id, target_name,
              coverage, coverage_reasons, record)
         VALUES ($1, $2, $3, $4, '1', $5, $6, $7, $8, $9)",
    )
    .bind(workspace)
    .bind(fixture.id)
    .bind(fixture.provider)
    .bind(fixture.rule_id)
    .bind(fixture.target_id)
    .bind(fixture.target_name)
    .bind(fixture.coverage)
    .bind(fixture.coverage_reasons.to_vec())
    .bind(sqlx::types::Json(&fixture.record))
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO observations
             (workspace_id, id, check_id, label, detail, recorded_at, source)
         VALUES ($1, $2, $3, $4, $5, $6::timestamptz, $7)",
    )
    .bind(workspace)
    .bind(fixture.observation_id)
    .bind(fixture.id)
    .bind(fixture.observation_label)
    .bind(fixture.observation_detail)
    .bind(fixture.checked_at)
    .bind(fixture.observation_source)
    .execute(pool)
    .await
    .unwrap();
}

fn main_evidence_json(fixture: &ConnectorCheckFixture<'_>, health: &str) -> Value {
    json!({
        "id": fixture.id,
        "title": fixture.title,
        "description": fixture.description,
        "repository": fixture.repository,
        "checkedAt": fixture.checked_at,
        "status": fixture.status,
        "rule": fixture.rule,
        "observations": [{
            "id": fixture.observation_id,
            "label": fixture.observation_label,
            "detail": fixture.observation_detail,
            "recordedAt": fixture.checked_at,
            "source": fixture.observation_source,
        }],
        "source": {
            "provider": fixture.provider,
            "targetName": fixture.target_name,
            "coverage": fixture.coverage,
            "coverageReasons": fixture.coverage_reasons,
            "health": health,
        },
    })
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn pre_pr_connector_checks_keep_identical_evidence_revision_digest_after_upgrade() {
    let pool = crate::test_support::connect_and_migrate_env(
        "OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL",
    )
    .await;
    let workspace = access::random_token().unwrap();
    sqlx::query("INSERT INTO workspaces (id) VALUES ($1)")
        .bind(&workspace)
        .execute(&pool)
        .await
        .unwrap();
    sqlx::query(
        "INSERT INTO connector_health_events (workspace_id, provider, state)
         VALUES
             ($1, 'github', 'verified'),
             ($1, 'google_workspace', 'verified'),
             ($1, 'email_domain', 'verified')",
    )
    .bind(&workspace)
    .execute(&pool)
    .await
    .unwrap();

    let pre_pr_fixtures = [
        ConnectorCheckFixture {
            id: "pre-pr-passed",
            title: "Approved organization owners",
            description: "Synthetic pre-PR passed connector check",
            repository: "example/pre-pr",
            checked_at: "2026-01-01T00:00:00Z",
            status: "passed",
            rule: "Every organization owner is approved.",
            provider: "github",
            rule_id: "github.owners",
            target_id: "org-pre-pr",
            target_name: "example",
            coverage: "complete",
            coverage_reasons: &[],
            record: json!({}),
            observation_id: "obs-pre-pr-passed",
            observation_label: "Owners",
            observation_detail: "All owners approved.",
            observation_source: "GitHub",
        },
        ConnectorCheckFixture {
            id: "pre-pr-failed",
            title: "Public repositories are approved",
            description: "Synthetic pre-PR failed connector check",
            repository: "example/pre-pr",
            checked_at: "2026-01-02T00:00:00Z",
            status: "failed",
            rule: "No unapproved public repositories exist.",
            provider: "github",
            rule_id: "github.visibility",
            target_id: "org-pre-pr",
            target_name: "example",
            coverage: "partial",
            coverage_reasons: &["pagination_gap"],
            record: json!({}),
            observation_id: "obs-pre-pr-failed",
            observation_label: "Visibility",
            observation_detail: "Unapproved public repository found.",
            observation_source: "GitHub",
        },
        ConnectorCheckFixture {
            id: "pre-pr-insufficient",
            title: "Administrator 2-Step Verification",
            description: "Synthetic pre-PR insufficient connector check",
            repository: "C03example",
            checked_at: "2026-01-03T00:00:00Z",
            status: "insufficient_evidence",
            rule: "Confirmed administrators enforce 2SV.",
            provider: "google_workspace",
            rule_id: "google-workspace.selected-super-admin-2sv",
            target_id: "C03example",
            target_name: "example.com",
            coverage: "partial",
            coverage_reasons: &["unconfirmed_roster"],
            record: json!({
                "settings": [{
                    "key": "excluded_accounts",
                    "label": "Excluded accounts",
                    "state": "unset",
                }]
            }),
            observation_id: "obs-pre-pr-insufficient",
            observation_label: "Roster",
            observation_detail: "Administrator roster difference pending.",
            observation_source: "Google Workspace",
        },
    ];
    for fixture in &pre_pr_fixtures {
        insert_connector_check(&pool, &workspace, fixture).await;
    }

    let reviewer_code = crate::members::codes::issue_code(
        &pool,
        &workspace,
        "auditor",
        Role::Reviewer,
        Some("pre-pr-passed"),
    )
    .await
    .unwrap();
    let operator_code =
        crate::members::codes::issue_code(&pool, &workspace, "operator", Role::Operator, None)
            .await
            .unwrap();
    let state = AppState {
        pool: pool.clone(),
        evidence_store: None,
        access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
        oidc: None,
        github: None,
    };
    let app = crate::app(state.clone(), Path::new("unused"));
    let auditor = sign_in(&app, reviewer_code).await;
    let operator = sign_in(&app, operator_code).await;
    let member = access::Member::new(
        &workspace,
        "operator",
        Role::Operator,
        &crate::capabilities::UNCHANGED_INTERNAL_MEMBER,
    );

    let mut pre_pr_expected = Vec::with_capacity(pre_pr_fixtures.len());
    {
        let mut tx = pool.begin().await.unwrap();
        for fixture in &pre_pr_fixtures {
            let main_json = main_evidence_json(fixture, "verified");
            let expected_digest =
                crate::check_review_store::revision_digest(&workspace, &main_json, None).unwrap();
            let revision =
                crate::check_review::evidence_revision(&state, &mut tx, &member, fixture.id)
                    .await
                    .unwrap();
            assert_eq!(revision.digest, expected_digest, "{}", fixture.id);
            assert!(
                revision.evidence["source"].get("ruleId").is_none(),
                "{}",
                fixture.id
            );
            assert!(
                revision.evidence["source"].get("unsetSettings").is_none(),
                "{}",
                fixture.id
            );
            assert_eq!(revision.evidence, main_json, "{}", fixture.id);
            pre_pr_expected.push((main_json, expected_digest));
        }
        tx.rollback().await.unwrap();
    }

    // A pre-PR accepted disposition pinned to the main digest stays accepted after upgrade.
    let (passed_json, passed_digest) = &pre_pr_expected[0];
    sqlx::query(
        "INSERT INTO review_evidence_receipts
             (workspace_id, check_id, evidence_revision_digest, evidence)
         VALUES ($1, 'pre-pr-passed', $2, $3)",
    )
    .bind(&workspace)
    .bind(passed_digest)
    .bind(sqlx::types::Json(passed_json))
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_dispositions
             (workspace_id, check_id, revision_number, disposition, rationale,
              reviewer_member_id, evidence_revision_digest)
         VALUES ($1, 'pre-pr-passed', 1, 'accepted', 'Accepted before upgrade.', 'auditor', $2)",
    )
    .bind(&workspace)
    .bind(passed_digest)
    .execute(&pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO review_mutation_requests
             (workspace_id, check_id, member_id, request_id, evidence_revision_digest,
              action_digest, adds_history)
         VALUES ($1, 'pre-pr-passed', 'auditor', 'pre-pr-accept-1', $2, $3, true)",
    )
    .bind(&workspace)
    .bind(passed_digest)
    .bind([0u8; 32].as_slice())
    .execute(&pool)
    .await
    .unwrap();

    let (status, review) = call(&app, "/api/checks/pre-pr-passed/review", &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{review}");
    assert_eq!(review["evidenceRevisionDigest"], passed_digest.as_str());
    assert_eq!(review["disposition"], "accepted");
    assert_eq!(review["currentDisposition"]["disposition"], "accepted");
    assert_eq!(
        review["currentDisposition"]["evidenceRevisionDigest"],
        passed_digest.as_str()
    );
    assert!(review["evidence"]["source"].get("ruleId").is_none());
    assert!(review["evidence"]["source"].get("unsetSettings").is_none());

    let receipt_path = format!("/api/checks/pre-pr-passed/review/revisions/{passed_digest}");
    let (status, receipt) = call(&app, &receipt_path, &auditor, None).await;
    assert_eq!(status, StatusCode::OK, "{receipt}");
    assert_eq!(receipt["evidenceRevisionDigest"], passed_digest.as_str());
    assert_eq!(receipt["evidence"], *passed_json);

    // Post-PR `setting_not_set` check with `RuleParameters` (`record->'settings'`) exposes both
    // `source.ruleId` and `source.unsetSettings`.
    let post_pr_rule_params = ConnectorCheckFixture {
        id: "post-pr-rule-params",
        title: "Accounts of people who left are suspended",
        description: "Synthetic post-PR RuleParameters setting_not_set check",
        repository: "C03example",
        checked_at: "2026-01-04T00:00:00Z",
        status: "insufficient_evidence",
        rule: "Leavers are suspended after grace days.",
        provider: "google_workspace",
        rule_id: "google-workspace.leavers-suspended",
        target_id: "C03example",
        target_name: "example.com",
        coverage: "partial",
        coverage_reasons: &["setting_not_set"],
        record: json!({
            "settings": [
                {
                    "key": "leaver_grace_days",
                    "label": "Leaver grace days",
                    "state": "unset",
                },
                {
                    "key": "excluded_accounts",
                    "label": "Excluded accounts",
                    "state": "unset",
                },
            ],
            "blockingSettings": ["leaver_grace_days"],
        }),
        observation_id: "obs-post-pr-rule-params",
        observation_label: "Evidence gap",
        observation_detail: "Leaver grace days is not set.",
        observation_source: "Open Compliance test settings",
    };
    insert_connector_check(&pool, &workspace, &post_pr_rule_params).await;

    // Post-PR non-`RuleParameters` `setting_not_set` check (no `record->'settings'`) omits
    // `source.ruleId` and exposes `source.unsetSettings` directly from `blockingSettings`.
    let post_pr_email_domain = ConnectorCheckFixture {
        id: "post-pr-email-domain",
        title: "DKIM key published",
        description: "Synthetic post-PR email-domain setting_not_set check",
        repository: "example.com",
        checked_at: "2026-01-05T00:00:00Z",
        status: "insufficient_evidence",
        rule: "Every configured DKIM selector publishes a valid DNS TXT key.",
        provider: "email_domain",
        rule_id: "email-domain-dkim-key-published",
        target_id: "example.com",
        target_name: "example.com",
        coverage: "partial",
        coverage_reasons: &["setting_not_set"],
        record: json!({
            "blockingSettings": ["DKIM selectors"],
        }),
        observation_id: "obs-post-pr-email-domain",
        observation_label: "DKIM selectors",
        observation_detail: "No DKIM selectors are configured for example.com.",
        observation_source: "Email domain configuration",
    };
    insert_connector_check(&pool, &workspace, &post_pr_email_domain).await;

    let (status, rule_params_detail) =
        call(&app, "/api/checks/post-pr-rule-params", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{rule_params_detail}");
    assert_eq!(
        rule_params_detail["check"]["source"]["ruleId"],
        "google-workspace.leavers-suspended"
    );
    assert_eq!(
        rule_params_detail["check"]["source"]["unsetSettings"],
        json!(["Leaver grace days"])
    );

    let (status, email_domain_detail) =
        call(&app, "/api/checks/post-pr-email-domain", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{email_domain_detail}");
    assert!(
        email_domain_detail["check"]["source"]
            .get("ruleId")
            .is_none()
    );
    assert_eq!(
        email_domain_detail["check"]["source"]["unsetSettings"],
        json!(["DKIM selectors"])
    );

    {
        let mut tx = pool.begin().await.unwrap();
        let rule_params_rev =
            crate::check_review::evidence_revision(&state, &mut tx, &member, "post-pr-rule-params")
                .await
                .unwrap();
        assert_eq!(
            rule_params_rev.evidence["source"]["ruleId"],
            "google-workspace.leavers-suspended"
        );
        assert_eq!(
            rule_params_rev.evidence["source"]["unsetSettings"],
            json!(["Leaver grace days"])
        );

        let email_domain_rev = crate::check_review::evidence_revision(
            &state,
            &mut tx,
            &member,
            "post-pr-email-domain",
        )
        .await
        .unwrap();
        assert!(email_domain_rev.evidence["source"].get("ruleId").is_none());
        assert_eq!(
            email_domain_rev.evidence["source"]["unsetSettings"],
            json!(["DKIM selectors"])
        );
        tx.rollback().await.unwrap();
    }
}

mod exceptions;
mod people;
