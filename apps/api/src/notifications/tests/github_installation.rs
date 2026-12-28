use std::{num::NonZeroU64, sync::Arc};

use axum::{Router, http::StatusCode};
use chrono::{Days, NaiveDate};
use serde_json::{Value, json};
use sqlx::PgPool;
use url::Url;

use super::*;
use crate::{
    connector_contract::RuleIdentity,
    github_routes::Connection,
    github_tests::rules::{BRANCH_PROTECTED, ORGANIZATION_RULES},
    github_transport::{AppCredentials, GitHubTransport},
};

const MY_WORK: &str = "/api/my-work";
const REMEDIATIONS: &str = "/api/remediations";

fn test_rsa_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

fn github_state(pool: &PgPool, workspace: &str, key: &[u8], installation: Option<u64>) -> AppState {
    let github = installation.map(|id| {
        Arc::new(Connection::for_test(
            workspace.to_owned(),
            AppCredentials::new(
                NonZeroU64::new(1).unwrap(),
                NonZeroU64::new(id).unwrap(),
                key,
            )
            .unwrap(),
            GitHubTransport::with_api(Url::parse("http://127.0.0.1:9/").unwrap()).unwrap(),
        )) as Arc<dyn std::any::Any + Send + Sync>
    });
    app_state(pool, github)
}

#[allow(clippy::too_many_arguments)]
async fn record_github_check(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    title: &str,
    rule: RuleIdentity,
    target_id: &str,
    target_name: &str,
    checked_at: &str,
    installation: Option<u64>,
) {
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$3,'Synthetic check',$4,$5::timestamptz,'failed',$6)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(title)
    .bind(target_name)
    .bind(checked_at)
    .bind(rule.version)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
             coverage_reasons,record)
         VALUES ($1,$2,'github',$3,$4,$5,$6,'complete','{}','{}')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule.id)
    .bind(rule.version)
    .bind(target_id)
    .bind(target_name)
    .execute(pool)
    .await
    .unwrap();
    if let Some(installation_id) = installation {
        sqlx::query(
            "INSERT INTO github_organization_reads (workspace_id,check_id,installation_id)
             VALUES ($1,$2,$3::text::numeric)",
        )
        .bind(workspace)
        .bind(check_id)
        .bind(installation_id.to_string())
        .execute(pool)
        .await
        .unwrap();
    }
}

#[allow(clippy::too_many_arguments)]
async fn open_remediation(
    pool: &PgPool,
    app: &Router,
    workspace: &str,
    cookie: &str,
    owner: &str,
    request_id: &str,
    check_id: &str,
    due_on: NaiveDate,
) -> i64 {
    let (status, body) = call(
        app,
        REMEDIATIONS,
        Some(cookie),
        Some(json!({
            "workspaceId": workspace,
            "memberId": owner,
            "requestId": request_id,
            "sourceKind": "connector_check",
            "sourceId": check_id,
            "ownerMemberId": owner,
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{check_id}: {body}");
    let id: i64 = body["id"].as_str().unwrap().parse().unwrap();
    sqlx::query(
        "UPDATE remediation_tasks SET default_due_on = $3, due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(workspace)
    .bind(id)
    .bind(due_on)
    .execute(pool)
    .await
    .unwrap();
    id
}

async fn seed_expired_exception(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    title: &str,
    owner: &str,
    expires_on: NaiveDate,
) {
    let mut connection = pool.acquire().await.unwrap();
    let check = crate::checks::read_for_operators(&mut connection, workspace, check_id)
        .await
        .unwrap()
        .pop()
        .unwrap();
    let evidence = serde_json::to_value(check).unwrap();
    let digest = crate::check_review_store::revision_digest(workspace, &evidence, None).unwrap();
    sqlx::query(
        "INSERT INTO review_evidence_receipts (workspace_id,check_id,evidence_revision_digest,evidence)
         VALUES ($1,$2,$3,jsonb_build_object('title',$4::text,'status','failed'))
         ON CONFLICT DO NOTHING",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(&digest)
    .bind(title)
    .execute(pool)
    .await
    .unwrap();
    let expires_at = format!("{expires_on}T12:00:00Z");
    let proposed_on = expires_on.checked_sub_days(Days::new(3)).unwrap();
    let proposed_at = format!("{proposed_on}T12:00:00Z");
    let exception_id: i64 = sqlx::query_scalar(
        "INSERT INTO check_exception_proposals
            (workspace_id,check_id,evidence_revision_digest,owner_member_id,reason,expires_at,
             proposed_at,proposed_by_member_id,request_id)
         VALUES ($1,$2,$3,$4,'Synthetic reason',$5::timestamptz,$6::timestamptz,$4,$2)
         RETURNING id",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(&digest)
    .bind(owner)
    .bind(&expires_at)
    .bind(&proposed_at)
    .fetch_one(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO check_exception_decisions
            (workspace_id,check_id,exception_id,decision,reason,decided_by_member_id,request_id)
         VALUES ($1,$2,$3,'approved','Synthetic approval','decider',$2)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(exception_id)
    .execute(pool)
    .await
    .unwrap();
}

/// Moves today's digest claim and delivery dedupe keys to an earlier day so a subsequent
/// `prepare_digests` call simulates the next daily digest run in the same workspace.
pub(super) async fn advance_digest_day(pool: &PgPool, workspace: &str, step: i32) {
    sqlx::query(sqlx::AssertSqlSafe(format!(
        "UPDATE notification_digests
         SET digest_on = digest_on - $2
         WHERE workspace_id = $1 AND digest_on = {TODAY_UTC}"
    )))
    .bind(workspace)
    .bind(step)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "UPDATE notification_deliveries
         SET dedupe_key = dedupe_key || ':day-' || $2::text
         WHERE workspace_id = $1 AND event = 'work_digest'
           AND dedupe_key NOT LIKE '%:day-%'",
    )
    .bind(workspace)
    .bind(step)
    .execute(pool)
    .await
    .unwrap();
}

fn captured_digest_items(
    captured: &Captured,
    workspace: &str,
    recipient: &str,
) -> Vec<Vec<(String, String, bool)>> {
    captured
        .lock()
        .unwrap()
        .iter()
        .filter_map(|(_, _, body)| {
            let payload: Value = serde_json::from_slice(body).unwrap();
            (payload["event"] == "work_digest"
                && payload["workspaceId"] == workspace
                && payload["recipientMemberId"] == recipient)
                .then(|| {
                    payload["items"]
                        .as_array()
                        .unwrap()
                        .iter()
                        .map(|item| {
                            (
                                item["title"].as_str().unwrap().to_owned(),
                                item["dueOn"].as_str().unwrap().to_owned(),
                                item["overdue"].as_bool().unwrap(),
                            )
                        })
                        .collect()
                })
        })
        .collect()
}

fn my_work_due_items(body: &Value) -> Vec<(String, String, bool)> {
    let mut items = Vec::new();
    for (group, overdue) in [("overdue", true), ("dueSoon", false)] {
        for item in body["groups"][group]["items"].as_array().unwrap() {
            items.push((
                item["title"].as_str().unwrap().to_owned(),
                item["dueOn"].as_str().unwrap().to_owned(),
                overdue,
            ));
        }
    }
    items
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn daily_digest_follows_replaced_github_installation_and_omits_org_work_without_one() {
    with_isolated_pool("oc_notify_gh", |pool| async move {
        let key = test_rsa_key();
        let (smtp_port, received) = fake_smtp().await;
        let (webhook_url, captured) = webhook_receiver().await;
        let config = config(Some(smtp_port), Some(webhook_url));
        let workspace = unique("notify-gh-replace");
        let other_workspace = unique("notify-gh-none");
        let address = format!("{workspace}@northwind.example");
        let other_address = format!("{other_workspace}@northwind.example");

        let state_a = github_state(&pool, &workspace, &key, Some(101));
        let state_b = github_state(&pool, &workspace, &key, Some(202));
        let state_none = github_state(&pool, &workspace, &key, None);
        let app_a = app_with_state(state_a.clone(), None);
        let app_b = app_with_state(state_b.clone(), None);

        let priya = sign_in(&pool, &app_a, &workspace, "priya", Role::Operator).await;
        members::store::save_profile(
            &mut pool.acquire().await.unwrap(),
            &workspace,
            "priya",
            "Priya Shah",
            Some(&address),
            None,
        )
        .await
        .unwrap();

        let today = today(&pool).await;
        let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
        let two_days_ago = today.checked_sub_days(Days::new(2)).unwrap();
        let three_days_ago = today.checked_sub_days(Days::new(3)).unwrap();
        let tomorrow = today.checked_add_days(Days::new(1)).unwrap();
        let yesterday_at = format!("{yesterday}T09:00:00Z");
        let today_at = format!("{today}T01:00:00Z");
        let [org_2fa, members_2fa, collaborators_2fa, ..] = ORGANIZATION_RULES;

        // Installation A (101) overdue org remediation task and expired org exception.
        record_github_check(
            &pool,
            &workspace,
            "org-a-task",
            "Org 2FA enforcement (inst A)",
            org_2fa,
            "9001",
            "northwind",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "open-org-a-task",
            "org-a-task",
            two_days_ago,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "org-a-expired-exc",
            "Org members 2FA (inst A)",
            members_2fa,
            "9001",
            "northwind",
            &yesterday_at,
            Some(101),
        )
        .await;
        seed_expired_exception(
            &pool,
            &workspace,
            "org-a-expired-exc",
            "Org members 2FA exception (inst A)",
            "priya",
            three_days_ago,
        )
        .await;

        // A pre-link org remediation task (no github_organization_reads row): counts for no installation.
        record_github_check(
            &pool,
            &workspace,
            "org-pre-link",
            "Legacy org 2FA check",
            collaborators_2fa,
            "8001",
            "legacy-org",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "open-org-pre-link",
            "org-pre-link",
            yesterday,
        )
        .await;
        sqlx::query(
            "DELETE FROM github_organization_reads WHERE workspace_id = $1 AND check_id = $2",
        )
        .bind(&workspace)
        .bind("org-pre-link")
        .execute(&pool)
        .await
        .unwrap();

        // A repository-level GitHub remediation task must survive installation replacement and removal.
        record_github_check(
            &pool,
            &workspace,
            "repo-branch-protection",
            "Branch protection on northwind/api",
            BRANCH_PROTECTED,
            "5001",
            "northwind/api",
            &yesterday_at,
            None,
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "open-repo-task",
            "repo-branch-protection",
            yesterday,
        )
        .await;

        // 1. On installation A (101): digest includes installation A's org items and the repo task,
        // and leaves out the pre-link org task.
        worker::prepare_digests(&state_a, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;

        let payloads = captured_digest_items(&captured, &workspace, "priya");
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            payloads[0],
            vec![
                (
                    "Org members 2FA exception (inst A)".into(),
                    three_days_ago.to_string(),
                    true
                ),
                (
                    "Org 2FA enforcement (inst A)".into(),
                    two_days_ago.to_string(),
                    true
                ),
                (
                    "Branch protection on northwind/api".into(),
                    yesterday.to_string(),
                    true
                ),
            ]
        );
        let emails_a = received_by(&received, &address);
        assert_eq!(emails_a.len(), 1);
        assert!(emails_a[0].contains("Org 2FA enforcement (inst A)"));
        assert!(emails_a[0].contains("Org members 2FA exception (inst A)"));
        assert!(emails_a[0].contains("Branch protection on northwind/api"));
        assert!(!emails_a[0].contains("Legacy org 2FA check"));

        // 2. Replace installation A (101) with installation B (202) and record installation B tasks.
        record_github_check(
            &pool,
            &workspace,
            "org-b-overdue",
            "Org collaborators 2FA (inst B)",
            collaborators_2fa,
            "9001",
            "northwind",
            &today_at,
            Some(202),
        )
        .await;
        open_remediation(
            &pool,
            &app_b,
            &workspace,
            &priya,
            "priya",
            "open-org-b-overdue",
            "org-b-overdue",
            two_days_ago,
        )
        .await;
        record_github_check(
            &pool,
            &workspace,
            "org-b-due-soon",
            "Org members 2FA due soon (inst B)",
            members_2fa,
            "9001",
            "northwind",
            &today_at,
            Some(202),
        )
        .await;
        open_remediation(
            &pool,
            &app_b,
            &workspace,
            &priya,
            "priya",
            "open-org-b-due-soon",
            "org-b-due-soon",
            tomorrow,
        )
        .await;

        captured.lock().unwrap().clear();
        received.lock().unwrap().clear();
        advance_digest_day(&pool, &workspace, 1).await;

        worker::prepare_digests(&state_b, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;

        let payloads = captured_digest_items(&captured, &workspace, "priya");
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            payloads[0],
            vec![
                (
                    "Org collaborators 2FA (inst B)".into(),
                    two_days_ago.to_string(),
                    true
                ),
                (
                    "Branch protection on northwind/api".into(),
                    yesterday.to_string(),
                    true
                ),
                (
                    "Org members 2FA due soon (inst B)".into(),
                    tomorrow.to_string(),
                    false
                ),
            ]
        );
        let emails_b = received_by(&received, &address);
        assert_eq!(emails_b.len(), 1);
        assert!(emails_b[0].contains("Org collaborators 2FA (inst B)"));
        assert!(emails_b[0].contains("Org members 2FA due soon (inst B)"));
        assert!(emails_b[0].contains("Branch protection on northwind/api"));
        assert!(!emails_b[0].contains("Org 2FA enforcement (inst A)"));
        assert!(!emails_b[0].contains("Org members 2FA exception (inst A)"));
        assert!(!emails_b[0].contains("Legacy org 2FA check"));

        // 3. Without any GitHub installation configured: all org tasks are dropped, repo task stays.
        captured.lock().unwrap().clear();
        received.lock().unwrap().clear();
        advance_digest_day(&pool, &workspace, 2).await;

        worker::prepare_digests(&state_none, &config).await.unwrap();
        deliver(&pool, &config, &workspace).await;

        let payloads = captured_digest_items(&captured, &workspace, "priya");
        assert_eq!(payloads.len(), 1);
        assert_eq!(
            payloads[0],
            vec![(
                "Branch protection on northwind/api".into(),
                yesterday.to_string(),
                true
            )]
        );
        let emails_none = received_by(&received, &address);
        assert_eq!(emails_none.len(), 1);
        assert!(emails_none[0].contains("Branch protection on northwind/api"));
        assert!(!emails_none[0].contains("(inst A)"));
        assert!(!emails_none[0].contains("(inst B)"));

        // 4. Another workspace with only GitHub organization work and no installation of its own
        // (even while `state_b` configures installation 202 for `workspace`) receives no digest.
        let other_state_202 = github_state(&pool, &other_workspace, &key, Some(202));
        let other_app = app_with_state(other_state_202, None);
        let omar = sign_in(&pool, &other_app, &other_workspace, "omar", Role::Operator).await;
        members::store::save_profile(
            &mut pool.acquire().await.unwrap(),
            &other_workspace,
            "omar",
            "Omar Patel",
            Some(&other_address),
            None,
        )
        .await
        .unwrap();
        record_github_check(
            &pool,
            &other_workspace,
            "other-org-task",
            "Other workspace org 2FA",
            org_2fa,
            "9009",
            "contoso",
            &yesterday_at,
            Some(202),
        )
        .await;
        open_remediation(
            &pool,
            &other_app,
            &other_workspace,
            &omar,
            "omar",
            "open-other-org-task",
            "other-org-task",
            yesterday,
        )
        .await;

        captured.lock().unwrap().clear();
        received.lock().unwrap().clear();
        worker::prepare_digests(&state_b, &config).await.unwrap();
        deliver(&pool, &config, &other_workspace).await;

        assert!(deliveries(&pool, &other_workspace).await.is_empty());
        assert!(captured_digest_items(&captured, &other_workspace, "omar").is_empty());
        assert!(received_by(&received, &other_address).is_empty());
    })
    .await;
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL"]
async fn daily_digest_and_my_work_list_the_same_github_tasks_for_one_workspace() {
    with_isolated_pool("oc_notify_gh", |pool| async move {
        let key = test_rsa_key();
        let (webhook_url, captured) = webhook_receiver().await;
        let config = config(None, Some(webhook_url.clone()));
        let workspace = unique("notify-gh-parity");
        let org_only_workspace = unique("notify-gh-empty");

        let state_a = github_state(&pool, &workspace, &key, Some(101));
        let state_b = github_state(&pool, &workspace, &key, Some(202));
        let state_none = github_state(&pool, &workspace, &key, None);
        let app_a = app_with_state(
            state_a.clone(),
            Some(super::config(None, Some(webhook_url.clone()))),
        );
        let app_b = app_with_state(
            state_b.clone(),
            Some(super::config(None, Some(webhook_url.clone()))),
        );
        let app_none = app_with_state(
            state_none.clone(),
            Some(super::config(None, Some(webhook_url.clone()))),
        );

        let priya = sign_in(&pool, &app_a, &workspace, "priya", Role::Operator).await;

        let today = today(&pool).await;
        let yesterday = today.checked_sub_days(Days::new(1)).unwrap();
        let two_days_ago = today.checked_sub_days(Days::new(2)).unwrap();
        let tomorrow = today.checked_add_days(Days::new(1)).unwrap();
        let in_ten_days = today.checked_add_days(Days::new(10)).unwrap();
        let yesterday_at = format!("{yesterday}T09:00:00Z");
        let today_at = format!("{today}T01:00:00Z");
        let [org_2fa, members_2fa, collaborators_2fa, ..] = ORGANIZATION_RULES;

        // Installation A (101): overdue remediation, due-soon remediation, expired exception,
        // and an upcoming remediation (which belongs in neither overdue/dueSoon nor the digest).
        record_github_check(
            &pool,
            &workspace,
            "parity-a-overdue",
            "Inst A overdue org remediation",
            org_2fa,
            "9101",
            "northwind",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "parity-a-overdue",
            "parity-a-overdue",
            yesterday,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-a-due-soon",
            "Inst A due-soon org remediation",
            members_2fa,
            "9101",
            "northwind",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "parity-a-due-soon",
            "parity-a-due-soon",
            tomorrow,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-a-expired",
            "Inst A expired org exception check",
            collaborators_2fa,
            "9101",
            "northwind",
            &yesterday_at,
            Some(101),
        )
        .await;
        seed_expired_exception(
            &pool,
            &workspace,
            "parity-a-expired",
            "Inst A expired org exception",
            "priya",
            two_days_ago,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-a-upcoming",
            "Inst A upcoming org remediation",
            org_2fa,
            "9102",
            "northwind-eu",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "parity-a-upcoming",
            "parity-a-upcoming",
            in_ten_days,
        )
        .await;

        // Installation B (202): overdue remediation, due-soon remediation, expired exception.
        record_github_check(
            &pool,
            &workspace,
            "parity-b-overdue",
            "Inst B overdue org remediation",
            org_2fa,
            "9201",
            "northwind-b",
            &today_at,
            Some(202),
        )
        .await;
        open_remediation(
            &pool,
            &app_b,
            &workspace,
            &priya,
            "priya",
            "parity-b-overdue",
            "parity-b-overdue",
            yesterday,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-b-due-soon",
            "Inst B due-soon org remediation",
            members_2fa,
            "9201",
            "northwind-b",
            &today_at,
            Some(202),
        )
        .await;
        open_remediation(
            &pool,
            &app_b,
            &workspace,
            &priya,
            "priya",
            "parity-b-due-soon",
            "parity-b-due-soon",
            tomorrow,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-b-expired",
            "Inst B expired org exception check",
            collaborators_2fa,
            "9201",
            "northwind-b",
            &today_at,
            Some(202),
        )
        .await;
        seed_expired_exception(
            &pool,
            &workspace,
            "parity-b-expired",
            "Inst B expired org exception",
            "priya",
            two_days_ago,
        )
        .await;

        // Repository-level GitHub tasks (overdue and due-soon).
        record_github_check(
            &pool,
            &workspace,
            "parity-repo-overdue",
            "Repo overdue remediation",
            BRANCH_PROTECTED,
            "5101",
            "northwind/api",
            &yesterday_at,
            None,
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "parity-repo-overdue",
            "parity-repo-overdue",
            yesterday,
        )
        .await;

        record_github_check(
            &pool,
            &workspace,
            "parity-repo-due-soon",
            "Repo due-soon remediation",
            BRANCH_PROTECTED,
            "5102",
            "northwind/web",
            &yesterday_at,
            None,
        )
        .await;
        open_remediation(
            &pool,
            &app_a,
            &workspace,
            &priya,
            "priya",
            "parity-repo-due-soon",
            "parity-repo-due-soon",
            tomorrow,
        )
        .await;

        // Compare My work and the daily digest for each installation state of the workspace.
        for (step, label, state, router, expected_count) in [
            (1, "installation 101", &state_a, &app_a, 5_usize),
            (2, "installation 202", &state_b, &app_b, 5_usize),
            (3, "no installation", &state_none, &app_none, 2_usize),
        ] {
            let (status, work_body) = call(router, MY_WORK, Some(&priya), None).await;
            assert_eq!(status, StatusCode::OK, "{label}: {work_body}");
            let expected = my_work_due_items(&work_body);
            assert_eq!(expected.len(), expected_count, "{label}: {expected:?}");

            captured.lock().unwrap().clear();
            worker::prepare_digests(state, &config).await.unwrap();
            deliver(&pool, &config, &workspace).await;

            let payloads = captured_digest_items(&captured, &workspace, "priya");
            assert_eq!(payloads.len(), 1, "{label}");
            assert_eq!(
                payloads[0], expected,
                "daily digest diverged from My work for {label}"
            );
            advance_digest_day(&pool, &workspace, step).await;
        }

        // A workspace with only GitHub organization tasks and no installation shows none in My work
        // and prepares no digest delivery.
        let org_only_state_a = github_state(&pool, &org_only_workspace, &key, Some(101));
        let org_only_app_a = app_with_state(org_only_state_a, None);
        let org_only_none = github_state(&pool, &org_only_workspace, &key, None);
        let org_only_app_none = app_with_state(
            org_only_none.clone(),
            Some(super::config(None, Some(webhook_url))),
        );
        let dana = sign_in(
            &pool,
            &org_only_app_a,
            &org_only_workspace,
            "dana",
            Role::Operator,
        )
        .await;
        record_github_check(
            &pool,
            &org_only_workspace,
            "org-only-task",
            "Org-only overdue remediation",
            org_2fa,
            "9301",
            "northwind-empty",
            &yesterday_at,
            Some(101),
        )
        .await;
        open_remediation(
            &pool,
            &org_only_app_a,
            &org_only_workspace,
            &dana,
            "dana",
            "open-org-only-task",
            "org-only-task",
            yesterday,
        )
        .await;

        let (status, empty_work) = call(&org_only_app_none, MY_WORK, Some(&dana), None).await;
        assert_eq!(status, StatusCode::OK, "{empty_work}");
        assert!(my_work_due_items(&empty_work).is_empty());

        captured.lock().unwrap().clear();
        worker::prepare_digests(&org_only_none, &config)
            .await
            .unwrap();
        deliver(&pool, &config, &org_only_workspace).await;

        assert!(deliveries(&pool, &org_only_workspace).await.is_empty());
        assert!(captured_digest_items(&captured, &org_only_workspace, "dana").is_empty());
    })
    .await;
}
