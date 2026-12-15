use std::{num::NonZeroU64, sync::Arc};

use url::Url;

use super::*;
use crate::{
    connector_contract::RuleIdentity,
    github_routes::Connection,
    github_tests::rules::{BRANCH_PROTECTED, ORGANIZATION_RULES},
    github_transport::{AppCredentials, GitHubTransport},
};

const NEEDS_ATTENTION: &str = "/api/workspace/readiness/needs-attention";
const REMEDIATIONS: &str = "/api/remediations";

pub(super) fn test_rsa_key() -> Vec<u8> {
    crate::test_support::rsa_private_key_pem().to_vec()
}

pub(super) fn app_with_github(
    pool: &PgPool,
    workspace: &str,
    key: &[u8],
    installation: Option<u64>,
) -> Router {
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
    crate::app(
        AppState {
            pool: pool.clone(),
            evidence_store: None,
            access: AccessPolicy::new(ORIGIN, false, false).unwrap(),
            oidc: None,
            github,
        },
        Path::new("unused"),
    )
}

#[allow(clippy::too_many_arguments)]
pub(super) async fn record_github_check(
    pool: &PgPool,
    workspace: &str,
    check_id: &str,
    rule: RuleIdentity,
    target_id: &str,
    target_name: &str,
    status: &str,
    checked_at: &str,
    installation: Option<u64>,
) {
    let (coverage, reasons): (&str, &[&str]) = if status == "insufficient_evidence" {
        ("unknown", &["missing_permission"])
    } else {
        ("complete", &[])
    };
    sqlx::query(
        "INSERT INTO checks (workspace_id,id,title,description,repository,checked_at,status,rule)
         VALUES ($1,$2,$3,'Synthetic check',$4,$5::timestamptz,$6::check_status,$7)",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule.title)
    .bind(target_name)
    .bind(checked_at)
    .bind(status)
    .bind(rule.version)
    .execute(pool)
    .await
    .unwrap();
    sqlx::query(
        "INSERT INTO connector_check_records
            (workspace_id,check_id,provider,rule_id,rule_version,target_id,target_name,coverage,
             coverage_reasons,record)
         VALUES ($1,$2,'github',$3,$4,$5,$6,$7,$8,'{}')",
    )
    .bind(workspace)
    .bind(check_id)
    .bind(rule.id)
    .bind(rule.version)
    .bind(target_id)
    .bind(target_name)
    .bind(coverage)
    .bind(reasons)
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

fn group_rows(body: &Value, group: &str) -> Vec<(String, String)> {
    body["groups"][group]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn page_rows(body: &Value) -> Vec<(String, String)> {
    body["group"]["items"]
        .as_array()
        .unwrap()
        .iter()
        .map(|item| {
            (
                item["kind"].as_str().unwrap().to_owned(),
                item["id"].as_str().unwrap().to_owned(),
            )
        })
        .collect()
}

fn attention_ids(body: &Value, group: &str) -> Vec<String> {
    body["groups"][group]["rows"]
        .as_array()
        .unwrap()
        .iter()
        .map(|row| row["id"].as_str().unwrap().to_owned())
        .collect()
}

fn remediation_ids(body: &Value) -> Vec<String> {
    body["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .map(|task| task["id"].as_str().unwrap().to_owned())
        .collect()
}

fn pair(kind: &str, id: impl ToString) -> (String, String) {
    (kind.to_owned(), id.to_string())
}

#[tokio::test]
#[ignore = "requires OPEN_COMPLIANCE_GITHUB_CAPTURE_TEST_DATABASE_URL for disposable PostgreSQL"]
async fn organization_results_stop_raising_work_attention_and_remediation_after_move() {
    let pool = pool().await;
    let key = test_rsa_key();
    let workspace = access::random_token().unwrap();
    let app_a = app_with_github(&pool, &workspace, &key, Some(101));
    let app_b = app_with_github(&pool, &workspace, &key, Some(202));
    let app_none = app_with_github(&pool, &workspace, &key, None);
    let priya = sign_in(&pool, &app_a, &workspace, "priya-shah", Role::Operator).await;
    let marcus = sign_in(&pool, &app_a, &workspace, "marcus-lee", Role::Operator).await;
    let today = today(&pool).await;
    let yesterday = behind(today, 1);
    let today_start = format!("{today}T00:00:00Z");
    let today_later = format!("{today}T01:00:00Z");
    let yesterday_at = format!("{yesterday}T09:00:00Z");

    let [org_2fa, members_2fa, collaborators_2fa, ..] = ORGANIZATION_RULES;

    // Installation A (101) results: failed org check, insufficient-evidence org check, failed org
    // check with an open remediation task, failed org check with an expired exception, and failed
    // org check with a pending exception proposal.
    record_github_check(
        &pool,
        &workspace,
        "org-a-failed",
        org_2fa,
        "9001",
        "northwind",
        "failed",
        &yesterday_at,
        Some(101),
    )
    .await;
    record_github_check(
        &pool,
        &workspace,
        "org-a-insufficient",
        members_2fa,
        "9001",
        "northwind",
        "insufficient_evidence",
        &yesterday_at,
        Some(101),
    )
    .await;
    record_github_check(
        &pool,
        &workspace,
        "org-a-remediated",
        collaborators_2fa,
        "9001",
        "northwind",
        "failed",
        &today_start,
        Some(101),
    )
    .await;
    record_github_check(
        &pool,
        &workspace,
        "org-a-expired-exc",
        org_2fa,
        "9002",
        "northwind-eu",
        "failed",
        &yesterday_at,
        Some(101),
    )
    .await;
    record_github_check(
        &pool,
        &workspace,
        "org-a-pending-exc",
        org_2fa,
        "9003",
        "northwind-ap",
        "failed",
        &yesterday_at,
        Some(101),
    )
    .await;

    // A repository-level GitHub failure (not an organization rule) must keep raising work across
    // installation changes.
    record_github_check(
        &pool,
        &workspace,
        "repo-failed",
        BRANCH_PROTECTED,
        "5001",
        "northwind/api",
        "failed",
        &yesterday_at,
        None,
    )
    .await;

    // An organization result recorded before the installation link existed (no row in
    // github_organization_reads) follows the Tests catalog rule: it stays in record history and
    // counts for no installation.
    record_github_check(
        &pool,
        &workspace,
        "org-pre-link",
        org_2fa,
        "8001",
        "legacy-org",
        "failed",
        &yesterday_at,
        None,
    )
    .await;

    // Open a remediation task on installation A's failed collaborator check and make it overdue.
    let (status, task_a) = call(
        &app_a,
        REMEDIATIONS,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "open-org-a-task",
            "sourceKind": "connector_check",
            "sourceId": "org-a-remediated",
            "ownerMemberId": "priya-shah",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task_a}");
    let task_a_id = task_a["id"].as_str().unwrap().to_owned();
    sqlx::query(
        "UPDATE remediation_tasks SET default_due_on = $3, due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_a_id.parse::<i64>().unwrap())
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();

    // Seed an approved expired exception and a pending exception proposal on installation A checks.
    let expired_digest = seed::evidence_digest(&pool, &workspace, "org-a-expired-exc").await;
    let expired_exc_id = seed::propose(
        &pool,
        &workspace,
        "org-a-expired-exc",
        &expired_digest,
        "priya-shah",
    )
    .await;
    sqlx::query(
        "UPDATE check_exception_proposals
         SET proposed_at = statement_timestamp() - interval '5 days',
             expires_at = statement_timestamp() - interval '2 days'
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(expired_exc_id)
    .execute(&pool)
    .await
    .unwrap();
    seed::approve(&pool, &workspace, expired_exc_id).await;

    let pending_digest = seed::evidence_digest(&pool, &workspace, "org-a-pending-exc").await;
    let pending_exc_id = seed::propose(
        &pool,
        &workspace,
        "org-a-pending-exc",
        &pending_digest,
        "priya-shah",
    )
    .await;

    // On installation A (101), installation A's org items and the repo failure are all active,
    // while the pre-installation-link org result is excluded (matching the Tests catalog).
    let (status, work_a) = call(&app_a, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{work_a}");
    assert_eq!(
        group_rows(&work_a, "waiting"),
        [
            pair("failed_check", "org-a-failed"),
            pair("failed_check", "repo-failed"),
            pair("insufficient_evidence", "org-a-insufficient"),
        ]
    );
    assert_eq!(
        group_rows(&work_a, "overdue"),
        [
            pair("expired_exception", expired_exc_id),
            pair("remediation_task", &task_a_id),
        ]
    );
    for item in work_a["groups"]["waiting"]["items"].as_array().unwrap() {
        if item["id"] == "org-a-failed" || item["id"] == "org-a-insufficient" {
            assert_eq!(
                item["checkAccount"],
                json!({"provider": "github", "targetId": "9001", "targetName": "northwind"})
            );
        }
    }
    let (status, marcus_work_a) = call(&app_a, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_work_a}");
    assert!(
        group_rows(&marcus_work_a, "waiting").contains(&pair("exception_decision", pending_exc_id)),
        "{marcus_work_a}"
    );

    let (status, attention_a) = call(&app_a, NEEDS_ATTENTION, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{attention_a}");
    assert_eq!(
        attention_ids(&attention_a, "overdueRemediations"),
        [task_a_id.as_str()]
    );
    assert_eq!(
        attention_ids(&attention_a, "expiredExceptions"),
        [expired_exc_id.to_string()]
    );

    let (status, remediations_a) = call(&app_a, REMEDIATIONS, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{remediations_a}");
    assert_eq!(remediation_ids(&remediations_a), [task_a_id.as_str()]);

    let (status, _) = call(
        &app_a,
        "/api/remediations/due-dates?sourceKind=connector_check&sourceId=org-a-failed",
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK);

    // Pre-installation-link org result is not eligible for new remediation, yet stays readable in
    // check history.
    let (status, body) = call(
        &app_a,
        "/api/remediations/due-dates?sourceKind=connector_check&sourceId=org-pre-link",
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "remediation_not_eligible");
    let (status, check_history) =
        call(&app_a, "/api/checks/org-pre-link", Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{check_history}");

    // Move the GitHub connection to installation B (202): installation A's organization results
    // stop raising My work, Needs attention, and Remediation items, while repository results and
    // record history stay intact.
    let (status, work_b) = call(&app_b, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{work_b}");
    assert_eq!(
        group_rows(&work_b, "waiting"),
        [pair("failed_check", "repo-failed")]
    );
    assert_eq!(group_rows(&work_b, "overdue"), []);

    let (status, waiting_page_b) = call(&app_b, "/api/my-work/waiting", Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{waiting_page_b}");
    assert_eq!(
        page_rows(&waiting_page_b),
        [pair("failed_check", "repo-failed")]
    );
    assert_eq!(
        waiting_page_b["group"]["items"][0]["checkAccount"]["provider"],
        "github"
    );
    let (status, overdue_page_b) = call(&app_b, "/api/my-work/overdue", Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{overdue_page_b}");
    assert_eq!(page_rows(&overdue_page_b), []);

    let (status, marcus_work_b) = call(&app_b, MY_WORK, Some(&marcus), None).await;
    assert_eq!(status, StatusCode::OK, "{marcus_work_b}");
    assert!(
        !group_rows(&marcus_work_b, "waiting")
            .contains(&pair("exception_decision", pending_exc_id)),
        "{marcus_work_b}"
    );

    let (status, attention_b) = call(&app_b, NEEDS_ATTENTION, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{attention_b}");
    assert_eq!(
        attention_ids(&attention_b, "overdueRemediations"),
        Vec::<String>::new()
    );
    assert_eq!(
        attention_ids(&attention_b, "expiredExceptions"),
        Vec::<String>::new()
    );

    let (status, remediations_b) = call(&app_b, REMEDIATIONS, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{remediations_b}");
    assert_eq!(remediation_ids(&remediations_b), Vec::<String>::new());

    // Earlier installation's failed org check can no longer open a new remediation task.
    let (status, body) = call(
        &app_b,
        "/api/remediations/due-dates?sourceKind=connector_check&sourceId=org-a-failed",
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "remediation_not_eligible");
    let (status, body) = call(
        &app_b,
        REMEDIATIONS,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "open-stale-org-a",
            "sourceKind": "connector_check",
            "sourceId": "org-a-failed",
            "ownerMemberId": "priya-shah",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::CONFLICT, "{body}");
    assert_eq!(body["error"], "remediation_not_eligible");

    // All earlier installation checks and the earlier remediation task remain in record history.
    for check_id in [
        "org-a-failed",
        "org-a-insufficient",
        "org-a-remediated",
        "org-pre-link",
    ] {
        let (status, body) = call(
            &app_b,
            &format!("/api/checks/{check_id}"),
            Some(&priya),
            None,
        )
        .await;
        assert_eq!(status, StatusCode::OK, "{check_id}: {body}");
    }
    let (status, task_history) = call(
        &app_b,
        &format!("{REMEDIATIONS}/{task_a_id}"),
        Some(&priya),
        None,
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task_history}");
    assert_eq!(task_history["id"], task_a_id);

    // Same-organization reinstall: installation B (202) runs on org 9001 and fails the same rule.
    // Installation A's open task must neither hide installation B's failure nor be reused.
    record_github_check(
        &pool,
        &workspace,
        "org-b-failed",
        collaborators_2fa,
        "9001",
        "northwind",
        "failed",
        &today_later,
        Some(202),
    )
    .await;
    let (status, work_b_after) = call(&app_b, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{work_b_after}");
    assert_eq!(
        group_rows(&work_b_after, "waiting"),
        [
            pair("failed_check", "repo-failed"),
            pair("failed_check", "org-b-failed"),
        ]
    );
    let (status, task_b) = call(
        &app_b,
        REMEDIATIONS,
        Some(&priya),
        Some(json!({
            "workspaceId": workspace,
            "memberId": "priya-shah",
            "requestId": "open-org-b-task",
            "sourceKind": "connector_check",
            "sourceId": "org-b-failed",
            "ownerMemberId": "priya-shah",
            "severity": "high",
        })),
    )
    .await;
    assert_eq!(status, StatusCode::OK, "{task_b}");
    let task_b_id = task_b["id"].as_str().unwrap().to_owned();
    assert_ne!(task_b_id, task_a_id);
    let (status, remediations_b_after) = call(&app_b, REMEDIATIONS, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{remediations_b_after}");
    assert_eq!(remediation_ids(&remediations_b_after), [task_b_id.as_str()]);

    // Without a GitHub connection at all, no organization check or remediation task is raised,
    // while the repository check stays.
    let (status, work_none) = call(&app_none, MY_WORK, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{work_none}");
    assert_eq!(
        group_rows(&work_none, "waiting"),
        [pair("failed_check", "repo-failed")]
    );
    assert_eq!(group_rows(&work_none, "overdue"), []);
    let (status, remediations_none) = call(&app_none, REMEDIATIONS, Some(&priya), None).await;
    assert_eq!(status, StatusCode::OK, "{remediations_none}");
    assert_eq!(remediation_ids(&remediations_none), Vec::<String>::new());

    // Digest work (`due_work`) scopes GitHub organization items to the current installation,
    // matching My work: installation A lists installation A's overdue items, installation B drops
    // them until installation B's own task is overdue, and no installation lists none.
    let priya_member = access::Member::new(
        &workspace,
        "priya-shah",
        Role::Operator,
        &UNCHANGED_INTERNAL_MEMBER,
    );
    let mut connection = pool.acquire().await.unwrap();
    let due_a = due_work(&mut connection, &priya_member, None, NonZeroU64::new(101))
        .await
        .unwrap();
    assert_eq!(due_a.items.len(), 2);
    assert!(due_a.items.iter().all(|item| item.overdue));

    let due_b_before = due_work(&mut connection, &priya_member, None, NonZeroU64::new(202))
        .await
        .unwrap();
    assert!(
        due_b_before.items.is_empty(),
        "expected installation A's overdue organization work to be dropped on installation B"
    );

    let due_none = due_work(&mut connection, &priya_member, None, None)
        .await
        .unwrap();
    assert!(
        due_none.items.is_empty(),
        "expected no GitHub organization work when no installation is configured"
    );

    sqlx::query(
        "UPDATE remediation_tasks SET default_due_on = $3, due_on = $3
         WHERE workspace_id = $1 AND id = $2",
    )
    .bind(&workspace)
    .bind(task_b_id.parse::<i64>().unwrap())
    .bind(yesterday)
    .execute(&pool)
    .await
    .unwrap();
    let due_b_after = due_work(&mut connection, &priya_member, None, NonZeroU64::new(202))
        .await
        .unwrap();
    assert_eq!(due_b_after.items.len(), 1);
    assert_eq!(due_b_after.items[0].title, collaborators_2fa.title);
    assert!(due_b_after.items[0].overdue);
    let due_none_after = due_work(&mut connection, &priya_member, None, None)
        .await
        .unwrap();
    assert!(due_none_after.items.is_empty());
}
