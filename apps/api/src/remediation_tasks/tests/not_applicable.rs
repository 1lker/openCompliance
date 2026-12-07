use std::num::NonZeroU64;

use chrono::SecondsFormat;

use super::*;
use crate::{
    capabilities::Preset,
    connector_contract::{
        CheckResult, Collection, CollectionRun, Coverage, Observation, Outcome, Provider,
        RuleIdentity, Target,
    },
    github_store,
    github_transport::{Capture, Repository},
};

const NOT_APPLICABLE_AWS_RULE: RuleIdentity = RuleIdentity {
    id: "aws.backup-vault-lock",
    version: "aws.backup-vault-lock@1",
    provider: Provider::Aws,
    permissions: &["backup:ListBackupVaults"],
    check_prefix: "aws-backup-vault-lock",
    record_addressed: true,
    title: "AWS Backup vaults enforce Vault Lock",
    statement: "Every AWS Backup vault in scope enforces Vault Lock in compliance mode.",
};

/// Records an `exception_noted` review disposition through the review API as a reviewer granted
/// access to `check`.
async fn note_exception(f: &Fixture, check: &str, reviewer: &str, request_id: &str) {
    let cookie = f
        .login(&f.workspace, reviewer, Role::Reviewer, Some(check))
        .await;
    let digest = f.digest(check, &cookie).await;
    let (status, body) = f
        .call(
            &format!("/api/checks/{check}/review/disposition"),
            &cookie,
            Some(json!({
                "workspaceId": f.workspace,
                "memberId": reviewer,
                "evidenceRevisionDigest": digest,
                "requestId": request_id,
                "disposition": "exception_noted",
                "rationale": "Scope excludes production accounts that must be covered.",
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{body}");
    assert_eq!(body["disposition"], "exception_noted", "{body}");
}

/// Pushes a custom rule result through the token API and returns the stored check ID.
async fn push_custom_result(
    f: &Fixture,
    token: &str,
    rule_id: &str,
    key: &str,
    body: Value,
) -> (StatusCode, Value) {
    let request = Request::post(format!("/api/v1/custom-rules/{rule_id}/results"))
        .header(header::AUTHORIZATION, format!("Bearer {token}"))
        .header(header::CONTENT_TYPE, "application/json")
        .header("Idempotency-Key", key)
        .body(Body::from(body.to_string()))
        .unwrap();
    let response = f.app.clone().oneshot(request).await.unwrap();
    let status = response.status();
    let bytes = to_bytes(response.into_body(), 256 * 1024).await.unwrap();
    (
        status,
        serde_json::from_slice(&bytes).unwrap_or(Value::Null),
    )
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_disposition_on_not_applicable_connector_check_opens_task_and_keeps_provider() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;

    let finished = Utc::now() - Duration::hours(1);
    let result = CheckResult::new(
        Collection {
            rule: NOT_APPLICABLE_AWS_RULE,
            target: Target {
                id: "111122223333".into(),
                name: "AWS account 111122223333".into(),
            },
            run: CollectionRun {
                requested_scope: vec!["eu-west-1".into()],
                window_from: None,
                as_of: finished,
                collector_version: "test",
                started_at: finished,
                finished_at: finished,
            },
            coverage: Coverage::complete(),
        },
        Outcome::NotApplicable,
        vec![Observation {
            key: "vaults".into(),
            label: "Backup vaults".into(),
            detail: "No backup vaults found in eu-west-1.".into(),
            source: "AWS Backup".into(),
            observed_at: finished,
        }],
        "Every AWS Backup vault enforces Vault Lock.".into(),
    );
    assert_eq!(result.outcome(), Outcome::NotApplicable);
    let mut tx = f.pool.begin().await.unwrap();
    let check = contract::record(&mut tx, &w, &result).await.unwrap();
    tx.commit().await.unwrap();

    let due = due_in(14);
    // A not-applicable connector check itself is not a failing automated check, so opening a
    // connector_check task is refused cleanly with 409 rather than 500.
    let (status, refused) = f
        .call(
            "/api/remediations",
            &operator,
            Some(assignment(&w, "connector-na", &check, "owner", &due)),
        )
        .await;
    assert_eq!(
        (status, refused["error"].as_str()),
        (StatusCode::CONFLICT, Some("remediation_not_eligible")),
        "{refused}"
    );

    note_exception(&f, &check, "reviewer", "note-aws-na").await;

    let (status, defaults) = f
        .call(
            &format!("/api/remediations/due-dates?sourceKind=review_disposition&sourceId={check}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{defaults}");

    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "open-aws-na",
                "review_disposition",
                &check,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["sourceKind"], "review_disposition");
    assert_eq!(task["checkId"], check.as_str());
    assert_eq!(task["provider"], "aws");
    assert_eq!(task["checkDetail"]["result"], "not_applicable");
    assert_eq!(
        task["checkDetail"]["observations"][0]["label"],
        "Backup vaults"
    );
    assert!(
        task["checkDetail"].get("selfReported").is_none(),
        "connector check must not read as self-reported: {task}"
    );

    let id = task["id"].as_str().unwrap();
    let (status, read) = f
        .call(&format!("/api/remediations/{id}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["provider"], "aws");
    assert_eq!(read["checkDetail"]["result"], "not_applicable");
    assert!(read["checkDetail"].get("selfReported").is_none());

    let (status, listed) = f
        .call(
            &format!("/api/remediations?checkId={check}"),
            &operator,
            None,
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{listed}");
    assert_eq!(listed["tasks"][0]["id"], id);
    assert_eq!(listed["tasks"][0]["provider"], "aws");
    assert_eq!(
        listed["tasks"][0]["checkDetail"]["result"],
        "not_applicable"
    );
    assert!(
        listed["tasks"][0]["checkDetail"]
            .get("selfReported")
            .is_none()
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn review_disposition_on_not_applicable_custom_rule_opens_self_reported_task() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    sqlx::query(
        "UPDATE workspace_members SET presets = $3 WHERE workspace_id = $1 AND member_id = $2",
    )
    .bind(&w)
    .bind("operator")
    .bind(&[Preset::Administrator, Preset::ComplianceManager][..])
    .execute(&f.pool)
    .await
    .unwrap();
    f.login(&w, "owner", Role::Operator, None).await;

    let rule_id = "backups.restore-tested";
    let (status, defined) = f
        .call(
            "/api/custom-rules",
            &operator,
            Some(json!({
                "requestId": "define-backups-restore",
                "id": rule_id,
                "title": "Backup restore tested",
                "description": "Restores the latest backup into a scratch instance.",
                "passesWhen": "Every table restores and passes integrity checks.",
                "failsWhen": "The restore fails or tables do not match.",
                "cadenceHours": 24,
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{defined}");

    let (status, register) = f.call("/api/api-tokens", &operator, None).await;
    assert_eq!(status, StatusCode::OK, "{register}");
    let (status, created) = f
        .call(
            "/api/api-tokens",
            &operator,
            Some(json!({
                "requestId": "token-backup-script",
                "name": "Backup script",
                "scopes": ["push_results"],
                "customRules": [rule_id],
                "expiresOn": register["expiry"]["defaultExpiresOn"],
            })),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{created}");
    let token_value = created["value"].as_str().unwrap();

    let observed_at = (Utc::now() - Duration::hours(1)).to_rfc3339_opts(SecondsFormat::Secs, true);
    let (status, pushed) = push_custom_result(
        &f,
        token_value,
        rule_id,
        "restore-na-1",
        json!({
            "subject": "billing-db",
            "observedAt": observed_at,
            "outcome": "not_applicable",
            "coverage": { "state": "complete" },
            "observations": [{ "label": "Scope", "detail": "No production database on host." }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed}");
    assert_eq!(pushed["outcome"], "not_applicable", "{pushed}");
    let na_check = pushed["resultId"].as_str().unwrap().to_owned();

    note_exception(&f, &na_check, "reviewer", "note-custom-na").await;

    let due = due_in(14);
    let (status, task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "open-custom-na",
                "review_disposition",
                &na_check,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{task}");
    assert_eq!(task["checkId"], na_check.as_str());
    assert_eq!(task["targetName"], "billing-db");
    assert_eq!(
        task["provider"],
        Value::Null,
        "custom rule check must not default to github: {task}"
    );
    assert_eq!(task["checkDetail"]["result"], "not_applicable");
    assert_eq!(
        task["checkDetail"]["selfReported"],
        json!({
            "ruleId": rule_id,
            "ruleTitle": "Backup restore tested",
            "tokenName": "Backup script",
            "coverage": "complete",
            "coverageReason": null,
        }),
        "{task}"
    );

    let id = task["id"].as_str().unwrap();
    let (status, read) = f
        .call(&format!("/api/remediations/{id}"), &operator, None)
        .await;
    assert_eq!(status, StatusCode::OK, "{read}");
    assert_eq!(read["provider"], Value::Null);
    assert_eq!(read["checkDetail"]["result"], "not_applicable");
    assert_eq!(
        read["checkDetail"]["selfReported"],
        task["checkDetail"]["selfReported"]
    );

    // Also verify incomplete coverage carries coverageReason on a pushed check's task.
    let (status, pushed_failed) = push_custom_result(
        &f,
        token_value,
        rule_id,
        "restore-fail-1",
        json!({
            "subject": "ledger-db",
            "observedAt": observed_at,
            "outcome": "failed",
            "coverage": { "state": "incomplete", "reason": "Archive tables were skipped." },
            "observations": [{ "label": "Restore", "detail": "Checksum mismatch on ledger." }],
        }),
    )
    .await;
    assert_eq!(status, StatusCode::CREATED, "{pushed_failed}");
    let failed_check = pushed_failed["resultId"].as_str().unwrap().to_owned();
    note_exception(&f, &failed_check, "reviewer", "note-custom-fail").await;

    let (status, failed_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "open-custom-fail",
                "review_disposition",
                &failed_check,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{failed_task}");
    assert_eq!(failed_task["provider"], Value::Null);
    assert_eq!(failed_task["checkDetail"]["result"], "failed");
    assert_eq!(
        failed_task["checkDetail"]["selfReported"],
        json!({
            "ruleId": rule_id,
            "ruleTitle": "Backup restore tested",
            "tokenName": "Backup script",
            "coverage": "incomplete",
            "coverageReason": "Archive tables were skipped.",
        }),
        "{failed_task}"
    );
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn task_provider_omits_missing_provider_and_keeps_legacy_github_captures() {
    let f = fixture().await;
    let w = f.workspace.clone();
    let operator = f.login(&w, "operator", Role::Operator, None).await;
    f.login(&w, "owner", Role::Operator, None).await;

    // A check without connector_check_records or GitHub tables carries no provider.
    let unattributed = "check-no-provider";
    sqlx::query(
        "INSERT INTO checks (workspace_id, id, title, description, repository, checked_at, status, rule)
         VALUES ($1, $2, 'Unattributed check', 'Recorded without a connector row.',
                 'internal/service', statement_timestamp() - interval '1 hour', 'not_applicable', 'rule')",
    )
    .bind(&w)
    .bind(unattributed)
    .execute(&f.pool)
    .await
    .unwrap();
    note_exception(&f, unattributed, "reviewer", "note-unattributed").await;

    // A pre-contract GitHub capture (row in github_change_captures, none in connector_check_records)
    // still reads as github.
    let mut tx = f.pool.begin().await.unwrap();
    let captured = github_store::store_capture(
        &mut tx,
        None,
        &w,
        &Repository {
            owner: "northwind",
            name: "api",
        },
        NonZeroU64::new(1).unwrap(),
        Capture {
            repository_id: NonZeroU64::new(800),
            snapshot: serde_json::from_value(json!({
                "authorId": 1,
                "mergedAt": (Utc::now() - Duration::hours(1))
                    .to_rfc3339_opts(SecondsFormat::Secs, true),
                "headSha": "abcdabcdabcdabcdabcdabcdabcdabcdabcdabcd",
                "reviewsComplete": true,
                "dismissalHistoryComplete": true,
                "reviews": [],
                "dismissals": []
            }))
            .unwrap(),
            review_failure: None,
            dismissal_failure: None,
        },
    )
    .await
    .unwrap();
    sqlx::query("DELETE FROM connector_check_records WHERE workspace_id = $1 AND check_id = $2")
        .bind(&w)
        .bind(&captured.check_id)
        .execute(&mut *tx)
        .await
        .unwrap();
    tx.commit().await.unwrap();
    let legacy_github = captured.check_id;
    note_exception(&f, &legacy_github, "reviewer", "note-legacy-github").await;

    let due = due_in(14);
    let (status, plain_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "open-unattributed",
                "review_disposition",
                unattributed,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{plain_task}");
    assert_eq!(plain_task["provider"], Value::Null, "{plain_task}");
    assert_eq!(plain_task["checkDetail"]["result"], "not_applicable");
    assert!(plain_task["checkDetail"].get("selfReported").is_none());

    let (status, github_task) = f
        .call(
            "/api/remediations",
            &operator,
            Some(opening(
                &w,
                "open-legacy-github",
                "review_disposition",
                &legacy_github,
                "owner",
                &due,
            )),
        )
        .await;
    assert_eq!(status, StatusCode::OK, "{github_task}");
    assert_eq!(github_task["provider"], "github", "{github_task}");
    assert_eq!(github_task["checkDetail"]["result"], "failed");
    assert!(github_task["checkDetail"].get("selfReported").is_none());
}
